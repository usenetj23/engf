import AppKit
import Observation

public final class ErrorPresenter {
    enum Route {
        case sheet(on: NSWindow, bringForward: Bool)
        case standalone
        case later
    }

    private let model: AppModel
    private var isPresenting = false
    private var activationObserver: NSObjectProtocol?

    public init(model: AppModel) { self.model = model }

    public func start() { followErrors() }

    static func hosts(isVisible: Bool, isTitled: Bool, isPanel: Bool, isSheet: Bool, level: NSWindow.Level) -> Bool {
        guard !isSheet, level.rawValue <= NSWindow.Level.floating.rawValue else { return false }
        return DockIconController.keepsDockIcon(isPanel: isPanel, isTitled: isTitled, isVisible: isVisible, isMiniaturized: false)
    }

    private func followErrors() {
        let error = withObservationTracking { model.lastError } onChange: { [weak self] in
            Task { @MainActor in self?.followErrors() }
        }
        if let error { show(error) }
    }

    private func show(_ error: ModelError) {
        if isPresenting { return }
        switch Self.route() {
        case let .sheet(window, bringForward):
            presentSheet(error, on: window, bringForward: bringForward)
        case .standalone:
            isPresenting = true
            RunLoop.main.perform { [weak self] in
                MainActor.assumeIsolated { self?.runStandalone(error) }
            }
        case .later:
            waitForActivation()
        }
    }

    private func presentSheet(_ error: ModelError, on window: NSWindow, bringForward: Bool) {
        isPresenting = true
        if bringForward {
            NSApp.activate()
            window.makeKeyAndOrderFront(nil)
        }
        Self.topSheet(of: window).beginSheet(for: error) { [weak self] in self?.finished(error) }
    }

    private func runStandalone(_ error: ModelError) {
        switch Self.route() {
        case let .sheet(window, bringForward):
            presentSheet(error, on: window, bringForward: bringForward)
        case .standalone:
            NSAlert(error).runVisibly()
            finished(error)
        case .later:
            isPresenting = false
            waitForActivation()
        }
    }

    private func waitForActivation() {
        guard activationObserver == nil else { return }
        activationObserver = NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil,
                                                                    queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.becameActive() }
        }
    }

    private func becameActive() {
        if let observer = activationObserver { NotificationCenter.default.removeObserver(observer) }
        activationObserver = nil
        if let error = model.lastError { show(error) }
    }

    private func finished(_ error: ModelError) {
        isPresenting = false
        guard let current = model.lastError else { return }
        if current.id == error.id { model.lastError = nil } else { show(current) }
    }

    private static func route() -> Route {
        let inUse = NSApp.isActive || NSApp.keyWindow != nil
        let keyRoot = NSApp.keyWindow.map(rootWindow(of:))
        let candidates = (keyRoot.map { [$0] } ?? []) + NSApp.orderedWindows
        let host = candidates.first { window in
            hosts(isVisible: window.isVisible, isTitled: window.styleMask.contains(.titled), isPanel: window is NSPanel,
                  isSheet: window.isSheet, level: window.level)
        }
        if let host { return .sheet(on: host, bringForward: inUse) }
        return inUse ? .standalone : .later
    }

    private static func rootWindow(of window: NSWindow) -> NSWindow {
        var root = window
        while let parent = root.sheetParent { root = parent }
        return root
    }

    private static func topSheet(of window: NSWindow) -> NSWindow {
        var top = window
        while let sheet = top.attachedSheet { top = sheet }
        return top
    }
}

private extension NSAlert {
    convenience init(_ error: ModelError) {
        self.init()
        messageText = error.title
        informativeText = error.message
        addButton(withTitle: tr("OK"))
    }
}

private extension NSWindow {
    func beginSheet(for error: ModelError, then done: @escaping () -> Void) {
        NSAlert(error).beginSheetModal(for: self) { _ in done() }
    }
}
