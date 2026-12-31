import AppKit
import Carbon.HIToolbox
import Observation
import ENGFCore
import ENGFUI
import os

@MainActor
final class GlobalHotKey {
    private enum Slot: UInt32 { case monitor = 1, panel = 2 }

    private let model: AppModel
    private var hotKeys: [UInt32: EventHotKeyRef] = [:]
    private var handler: EventHandlerRef?
    private var observing = false
    private static var pressed: [UInt32: () -> Void] = [:]
    private let log = Logger(subsystem: "io.github.usenetj23.engf.app", category: "hotkey")

    init(model: AppModel) { self.model = model }

    func start() {
        guard !observing else { return }
        observing = true
        Self.pressed[Slot.monitor.rawValue] = { [weak model] in
            guard let model else { return }
            model.navigate(to: .networkMonitor)
            NSApp.activate(ignoringOtherApps: true)
            model.windowOpener?()
        }
        Self.pressed[Slot.panel.rawValue] = { [weak model] in model?.toggleDetachedPanel() }
        track()
    }

    func stop() {
        observing = false
        for slot in [Slot.monitor, .panel] { unregister(slot) }
    }

    private func track() {
        guard observing else { return }
        let (monitor, panel) = withObservationTracking {
            (model.settings.monitorShortcut, model.settings.panelShortcut)
        } onChange: { [weak self] in
            Task { @MainActor in self?.track() }
        }
        if monitor { register(.monitor, key: UInt32(kVK_ANSI_M), modifiers: UInt32(controlKey | optionKey | cmdKey)) }
        else { unregister(.monitor) }
        unregister(.panel)
        if let key = panel.keyCode {
            let ok = register(.panel, key: key, modifiers: panel.modifiers)
            model.panelShortcutProblem = ok ? nil : String(localized: "Another application already uses \(panel.title). Choose another combination.")
        } else {
            model.panelShortcutProblem = nil
        }
    }

    @discardableResult
    private func register(_ slot: Slot, key: UInt32, modifiers: UInt32) -> Bool {
        if hotKeys[slot.rawValue] != nil { return true }
        if handler == nil {
            var event = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
            InstallEventHandler(GetApplicationEventTarget(), { _, event, _ in
                var id = EventHotKeyID()
                GetEventParameter(event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID), nil,
                                  MemoryLayout<EventHotKeyID>.size, nil, &id)
                MainActor.assumeIsolated { GlobalHotKey.pressed[id.id]?() }
                return noErr
            }, 1, &event, nil, &handler)
        }
        let id = EventHotKeyID(signature: 0x654E_4746, id: slot.rawValue)
        var ref: EventHotKeyRef?
        let status = RegisterEventHotKey(key, modifiers, id, GetApplicationEventTarget(), 0, &ref)
        guard status == noErr, let ref else {
            log.error("The shortcut could not be registered: \(status, privacy: .public)")
            return false
        }
        hotKeys[slot.rawValue] = ref
        return true
    }

    private func unregister(_ slot: Slot) {
        if let ref = hotKeys.removeValue(forKey: slot.rawValue) { UnregisterEventHotKey(ref) }
    }
}
