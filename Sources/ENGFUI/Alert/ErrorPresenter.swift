import AppKit
import Observation

public final class ErrorPresenter {
    private let model: AppModel
    private var isShowing = false
    private var activation: NSObjectProtocol?

    public init(model: AppModel) { self.model = model }

    public func start() { track() }

    private func track() {
        let error = withObservationTracking { model.lastError } onChange: { [weak self] in
            Task { @MainActor in self?.track() }
        }
        if let error { present(error) }
    }

    private func present(_ error: ModelError) {
        guard !isShowing else { return }
        var key = NSApp.keyWindow
        while let parent = key?.sheetParent { key = parent }
        let host = ([key].compactMap { $0 } + NSApp.orderedWindows).first {
            Self.hosts(isVisible: $0.isVisible, isTitled: $0.styleMask.contains(.titled), isPanel: $0 is NSPanel,
                       isSheet: $0.isSheet, level: $0.level)
        }
        let inUse = NSApp.isActive || NSApp.keyWindow != nil
        if let host {
            isShowing = true
            if inUse { NSApp.activate(); host.makeKeyAndOrderFront(nil) }
            var target = host
            while let sheet = target.attachedSheet { target = sheet }
            alert(for: error).beginSheetModal(for: target) { [weak self] _ in self?.dismissed(error) }
        } else if inUse {
            isShowing = true
            RunLoop.main.perform { [weak self] in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    NSApp.activate()
                    _ = self.alert(for: error).runModal()
                    self.dismissed(error)
                }
            }
        } else {
            guard activation == nil else { return }
            activation = NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    if let token = self.activation { NotificationCenter.default.removeObserver(token) }
                    self.activation = nil
                    if let error = self.model.lastError { self.present(error) }
                }
            }
        }
    }

    private func dismissed(_ error: ModelError) {
        isShowing = false
        if model.lastError?.id == error.id { model.lastError = nil }
        else if let next = model.lastError { present(next) }
    }

    private func alert(for error: ModelError) -> NSAlert {
        let alert = NSAlert()
        alert.messageText = error.title
        alert.informativeText = error.message
        alert.addButton(withTitle: "OK")
        return alert
    }

    static func hosts(isVisible: Bool, isTitled: Bool, isPanel: Bool, isSheet: Bool, level: NSWindow.Level) -> Bool {
        DockIconController.keepsDockIcon(isPanel: isPanel, isTitled: isTitled, isVisible: isVisible, isMiniaturized: false)
            && !isSheet && level.rawValue <= NSWindow.Level.floating.rawValue
    }
}
