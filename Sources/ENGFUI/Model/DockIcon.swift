import AppKit
import Observation

@MainActor
public final class DockIconController {
    private let model: AppModel
    private var observers: [NSObjectProtocol] = []
    private var pending = false

    public init(model: AppModel) { self.model = model }

    public func start() {
        guard observers.isEmpty else { return }
        let names: [Notification.Name] = [
            NSWindow.didBecomeKeyNotification, NSWindow.didChangeOcclusionStateNotification,
            NSWindow.willCloseNotification, NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification,
        ]
        observers = names.map {
            NotificationCenter.default.addObserver(forName: $0, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.scheduleUpdate() }
            }
        }
        trackSetting()
    }

    private func trackSetting() {
        _ = withObservationTracking { (model.settings.showMenuBarIcon, model.settings.showDockIcon) } onChange: { [weak self] in
            Task { @MainActor in self?.trackSetting() }
        }
        scheduleUpdate()
    }

    private func scheduleUpdate() {
        guard !pending else { return }
        pending = true
        DispatchQueue.main.async { [weak self] in
            MainActor.assumeIsolated {
                self?.pending = false
                self?.update()
            }
        }
    }

    private func update() {
        guard !NSApp.isHidden else { return }
        let hasWindow = NSApp.windows.contains { Self.keepsDockIcon(isPanel: $0 is NSPanel, isTitled: $0.styleMask.contains(.titled), isVisible: $0.isVisible, isMiniaturized: $0.isMiniaturized) }
        let showsDock = Self.showsDockIcon(dockIconOn: model.settings.showDockIcon, menuBarIconShown: model.settings.showMenuBarIcon, hasOpenWindow: hasWindow)
        let policy: NSApplication.ActivationPolicy = showsDock ? .regular : .accessory
        guard NSApp.activationPolicy() != policy else { return }
        NSApp.setActivationPolicy(policy)
        if showsDock, hasWindow { NSApp.activate(ignoringOtherApps: true) }
    }

    static func showsDockIcon(dockIconOn: Bool, menuBarIconShown: Bool, hasOpenWindow: Bool) -> Bool {
        dockIconOn || !menuBarIconShown || hasOpenWindow
    }

    static func keepsDockIcon(isPanel: Bool, isTitled: Bool, isVisible: Bool, isMiniaturized: Bool) -> Bool {
        if isMiniaturized { return true }
        return isVisible && isTitled && !isPanel
    }
}
