import SwiftUI
import AppKit
import Observation
import ENGFCore

@MainActor
public final class AlertPanelController {
    private let model: AppModel
    private var panel: AlertPanel?
    private var observing = false
    private var showWhenSized = false
    private var closedAlerts: Set<UUID> = []
    private var seenRequest = 0
    private var openedByUser = false
    private let bubble: AlertBubblePanel
    private var held = false
    private var askedInFullScreen = false
    private var watching: Task<Void, Never>?
    private var workspaceObservers: [NSObjectProtocol] = []
    private let fullScreen: () -> Bool
    private static let watchInterval = Duration.seconds(5)
    private(set) var passes = 0

    public convenience init(model: AppModel) {
        self.init(model: model, fullScreen: { FullScreen.isActive })
    }

    init(model: AppModel, fullScreen: @escaping () -> Bool) {
        self.model = model
        self.fullScreen = fullScreen
        bubble = AlertBubblePanel(model: model)
    }

    public func start() {
        guard !observing else { return }
        observing = true
        model.inputGuard.start { [weak model] in model?.settings.ignoreSyntheticInput ?? false }
        track()
    }

    public func stop() {
        observing = false
        watch(false)
        panel?.orderOut(nil)
        bubble.setShown(false)
    }

    static func showsBubble(waiting: Int, enabled: Bool, minimized: Bool, closedByUser: Bool) -> Bool {
        enabled && waiting > 0 && (minimized || closedByUser)
    }

    private func updateBubble() {
        bubble.setShown(!held && Self.showsBubble(waiting: model.pendingAlerts.count, enabled: observing && model.settings.showAlerts,
                                                  minimized: panel?.isMiniaturized == true,
                                                  closedByUser: !closedAlerts.isEmpty && panel?.isVisible != true))
    }

    static func holds(fullScreen: Bool, askedFor: Bool) -> Bool { fullScreen && !askedFor }

    private func isHeld() -> Bool {
        let full = fullScreen()
        askedInFullScreen = Self.keepsRequest(askedInFullScreen, fullScreen: full, appIsActive: NSApp.isActive)
        return Self.holds(fullScreen: full, askedFor: askedInFullScreen)
    }

    static func keepsRequest(_ asked: Bool, fullScreen: Bool, appIsActive: Bool) -> Bool {
        asked && (fullScreen || appIsActive)
    }

    private func watch(_ waiting: Bool) {
        guard waiting else {
            watching?.cancel()
            watching = nil
            for token in workspaceObservers { NSWorkspace.shared.notificationCenter.removeObserver(token) }
            workspaceObservers = []
            return
        }
        guard watching == nil else { return }
        let center = NSWorkspace.shared.notificationCenter
        workspaceObservers = [NSWorkspace.activeSpaceDidChangeNotification, NSWorkspace.didActivateApplicationNotification].map { name in
            center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.recheckFullScreen() }
            }
        }
        watching = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: Self.watchInterval)
                guard let self, !Task.isCancelled else { return }
                self.recheckFullScreen()
            }
        }
    }

    private func recheckFullScreen() {
        guard watching != nil, isHeld() != held else { return }
        update(ids: model.pendingAlerts.map(\.id), enabled: model.settings.showAlerts)
        updateBubble()
    }

    private func track() {
        guard observing else { return }
        passes += 1
        let (ids, enabled, request, editingAlert) = withObservationTracking {
            (model.pendingAlerts.map(\.id), model.settings.showAlerts, model.alertPanelRequest,
             model.ruleEditorRequest?.alert != nil)
        } onChange: { [weak self] in
            Task { @MainActor in self?.track() }
        }
        let asked = request != seenRequest
        seenRequest = request
        if asked {
            openedByUser = true
            askedInFullScreen = true
            closedAlerts = []
            if panel?.isMiniaturized == true { panel?.deminiaturize(nil) }
        }
        update(ids: ids, enabled: enabled)
        panel?.level = Self.level(editingAlert: editingAlert)
        if asked, panel?.isVisible == true { panel?.orderFrontRegardless() }
        updateBubble()
    }

    static func level(editingAlert: Bool) -> NSWindow.Level { editingAlert ? .floating : .modalPanel }

    private func update(ids: [UUID], enabled: Bool) {
        guard !ids.isEmpty, enabled else {
            showWhenSized = false
            closedAlerts = []
            openedByUser = false
            held = false
            askedInFullScreen = false
            watch(false)
            if panel?.isMiniaturized == true { panel?.deminiaturize(nil) }
            panel?.orderOut(nil)
            return
        }
        watch(true)
        held = isHeld()
        if held {
            showWhenSized = false
            if panel?.isVisible == true { panel?.orderOut(nil) }
            return
        }
        if model.settings.keepAlertsMinimized, !openedByUser, panel?.isVisible != true {
            closedAlerts = Set(ids)
            return
        }
        guard Self.reopens(waiting: ids, closed: closedAlerts) else { return }
        closedAlerts = []
        let p = panel ?? makePanel()
        guard !p.isVisible, !p.isMiniaturized else { return }
        let size = p.contentViewController?.view.fittingSize ?? .zero
        if size.width >= 1, size.height >= 1 { show(p, size: size) } else { showWhenSized = true }
    }

    private func show(_ p: AlertPanel, size: CGSize) {
        showWhenSized = false
        p.setContentSize(size)
        position(p)
        p.orderFrontRegardless()
        if Self.takesKeyboard(appIsActive: NSApp.isActive, typingInOwnTextField: isTypingInOwnTextField) { p.makeKey() }
    }

    static func reopens(waiting: [UUID], closed: Set<UUID>) -> Bool {
        waiting.contains { !closed.contains($0) }
    }

    static func takesKeyboard(appIsActive: Bool, typingInOwnTextField: Bool) -> Bool {
        appIsActive && !typingInOwnTextField
    }

    private var isTypingInOwnTextField: Bool {
        guard let window = NSApp.keyWindow, window !== panel else { return false }
        return (window.firstResponder as? NSText)?.isFieldEditor == true
    }

    private func makePanel() -> AlertPanel {
        let p = AlertPanel(contentRect: NSRect(x: 0, y: 0, width: ConnectionAlertView.cardWidth, height: 400),
                           styleMask: [.titled, .closable, .miniaturizable, .nonactivatingPanel, .fullSizeContentView],
                           backing: .buffered, defer: true)
        p.title = "eNGF connection alert"
        p.titleVisibility = .hidden
        p.titlebarAppearsTransparent = true
        let titlebar = AlertTitlebar(
            height: p.frame.height - p.contentLayoutRect.height,
            buttonsMaxX: p.standardWindowButton(.zoomButton)?.frame.maxX ?? AlertTitlebar.standard.buttonsMaxX)

        let view = ConnectionAlertView(titlebar: titlebar, onCardSize: { [weak self] size in
            DispatchQueue.main.async { self?.fit(to: size) }
        })
        let host = NSHostingController(rootView: view.environment(model))
        host.sizingOptions = []
        p.contentViewController = host
        p.isFloatingPanel = true
        p.level = Self.level(editingAlert: model.ruleEditorRequest?.alert != nil)
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hidesOnDeactivate = false
        p.isReleasedWhenClosed = false
        p.becomesKeyOnlyIfNeeded = false
        p.isMovableByWindowBackground = true
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        p.setAccessibilityLabel("eNGF connection alert")
        NotificationCenter.default.addObserver(forName: NSWindow.didMoveNotification, object: p, queue: nil) { [weak p] _ in
            MainActor.assumeIsolated {
                guard let p, !p.isPlacing else { return }
                p.userMovedTopLeft = NSPoint(x: p.frame.minX, y: p.frame.maxY)
            }
        }
        NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: p, queue: nil) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.closedAlerts = Set(self.model.pendingAlerts.map(\.id))
                self.showWhenSized = false
                Task { @MainActor in self.updateBubble() }
            }
        }
        for name in [NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification] {
            NotificationCenter.default.addObserver(forName: name, object: p, queue: nil) { [weak self] _ in
                Task { @MainActor in self?.updateBubble() }
            }
        }
        panel = p
        return p
    }

    private func position(_ p: AlertPanel) {
        if let moved = p.userMovedTopLeft { p.place { p.setFrameTopLeftPoint(moved) }; return }
        let mouse = NSEvent.mouseLocation
        guard let screen = NSScreen.screens.first(where: { NSMouseInRect(mouse, $0.frame, false) }) ?? NSScreen.main ?? NSScreen.screens.first else { return }
        p.place { p.setFrameTopLeftPoint(Self.alertTopLeft(size: p.frame.size, in: screen.visibleFrame)) }
    }

    private func fit(to size: CGSize) {
        guard let p = panel, size.width >= 1, size.height >= 1 else { return }
        guard p.isVisible else {
            if showWhenSized { show(p, size: size) }
            return
        }
        let content = p.contentRect(forFrameRect: p.frame)
        guard abs(content.width - size.width) >= 0.5 || abs(content.height - size.height) >= 0.5 else { return }
        let top = p.frame.maxY
        var frame = p.frameRect(forContentRect: NSRect(origin: content.origin, size: size))
        frame.origin.y = top - frame.height
        p.place { p.setFrame(frame, display: true) }
    }

    static func alertTopLeft(size: NSSize, in visible: NSRect) -> NSPoint {
        let free = max(0, visible.height - size.height)
        return NSPoint(x: (visible.midX - size.width / 2).rounded(), y: (visible.maxY - free * 0.3).rounded())
    }
}

final class AlertPanel: NSPanel {
    private(set) var isPlacing = false
    var userMovedTopLeft: NSPoint?
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    func place(_ move: () -> Void) {
        isPlacing = true
        defer { isPlacing = false }
        move()
    }
}
