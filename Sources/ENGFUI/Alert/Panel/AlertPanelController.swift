import SwiftUI
import AppKit
import Observation
import ENGFCore

@MainActor
public final class AlertPanelController {
    private let model: AppModel
    private let bubble: AlertBubblePanel
    private let fullScreen = FullScreenWatch()
    private let freeScreens: () -> [NSScreen]
    private var panel: AlertPanel?

    private var isRunning = false
    private var showsOnceSized = false
    private var putAside: Set<UUID> = []
    private var lastRequest = 0
    private var userOpened = false
    private var isHeld = false
    private var askedOverFullScreen = false
    private var usableScreens: [NSScreen] = NSScreen.screens
    private(set) var passes = 0

    public convenience init(model: AppModel) {
        self.init(model: model) { FullScreen.openScreens }
    }

    init(model: AppModel, screens: @escaping () -> [NSScreen]) {
        self.model = model
        freeScreens = screens
        bubble = AlertBubblePanel(model: model)
    }

    public func start() {
        if isRunning { return }
        isRunning = true
        model.inputGuard.start { [weak model] in model?.settings.ignoreSyntheticInput ?? false }
        observeModel()
    }

    public func stop() {
        isRunning = false
        fullScreen.stop()
        panel?.orderOut(nil)
        bubble.setShown(false)
    }


    private func observeModel() {
        guard isRunning else { return }
        passes += 1
        let snapshot = withObservationTracking {
            (waiting: model.pendingAlerts.map(\.id),
             enabled: model.settings.showAlerts,
             request: model.alertPanelRequest,
             editingAlert: model.ruleEditorRequest?.alert != nil)
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeModel() }
        }
        let isNewRequest = snapshot.request != lastRequest
        lastRequest = snapshot.request
        if isNewRequest { userAskedForPanel() }
        refresh(waiting: snapshot.waiting, enabled: snapshot.enabled)
        panel?.level = AlertPanelPolicy.level(editingAlert: snapshot.editingAlert)
        if isNewRequest, let panel, panel.isVisible { panel.orderFrontRegardless() }
        refreshBubble()
    }

    private func userAskedForPanel() {
        userOpened = true
        askedOverFullScreen = true
        putAside.removeAll()
        if let panel, panel.isMiniaturized { panel.deminiaturize(nil) }
    }


    private func refresh(waiting: [UUID], enabled: Bool) {
        guard enabled, !waiting.isEmpty else {
            clearAll()
            return
        }
        fullScreen.start { [weak self] activatedOwnApp in self?.fullScreenMayHaveChanged(activatedOwnApp: activatedOwnApp) }
        isHeld = measureHold()
        if isHeld {
            showsOnceSized = false
            if let panel, panel.isVisible { panel.orderOut(nil) }
            return
        }
        let isOnScreen = panel?.isVisible ?? false
        if model.settings.keepAlertsMinimized, !userOpened, !isOnScreen {
            putAside = Set(waiting)
            return
        }
        guard AlertPanelPolicy.reopens(waiting: waiting, closed: putAside) else { return }
        putAside.removeAll()
        let window = panel ?? createPanel()
        if window.isVisible || window.isMiniaturized { return }
        let size = window.contentViewController?.view.fittingSize ?? .zero
        if Self.isUsable(size) { present(window, size: size) } else { showsOnceSized = true }
    }

    private func clearAll() {
        showsOnceSized = false
        putAside.removeAll()
        userOpened = false
        isHeld = false
        askedOverFullScreen = false
        fullScreen.stop()
        if let panel, panel.isMiniaturized { panel.deminiaturize(nil) }
        panel?.orderOut(nil)
    }

    private func present(_ window: AlertPanel, size: CGSize) {
        showsOnceSized = false
        window.setContentSize(size)
        placeOnScreen(window)
        window.orderFrontRegardless()
        if AlertPanelPolicy.takesKeyboard(appIsActive: NSApp.isActive, typingInOwnTextField: isTypingElsewhere) { window.makeKey() }
    }

    private var isTypingElsewhere: Bool {
        guard let key = NSApp.keyWindow, key !== panel, let text = key.firstResponder as? NSText else { return false }
        return text.isFieldEditor
    }

    private func refreshBubble() {
        bubble.screens = usableScreens
        let closedOnAlerts = !putAside.isEmpty && !(panel?.isVisible ?? false)
        let wanted = AlertPanelPolicy.showsBubble(waiting: model.pendingAlerts.count, enabled: isRunning && model.settings.showAlerts,
                                                  minimized: panel?.isMiniaturized ?? false, closedByUser: closedOnAlerts)
        bubble.setShown(wanted && !isHeld)
    }


    private func measureHold() -> Bool {
        let every = NSScreen.screens
        let free = freeScreens()
        let isFullScreen = free.count < every.count
        askedOverFullScreen = AlertPanelPolicy.keepsRequest(askedOverFullScreen, fullScreen: isFullScreen, appIsActive: NSApp.isActive)
        usableScreens = free.isEmpty ? every : free
        return AlertPanelPolicy.holds(fullScreen: isFullScreen, anyDisplayFree: !free.isEmpty, askedFor: askedOverFullScreen)
    }

    private func fullScreenMayHaveChanged(activatedOwnApp: Bool?) {
        guard fullScreen.isRunning else { return }
        if let activatedOwnApp {
            askedOverFullScreen = AlertPanelPolicy.keepsRequest(askedOverFullScreen, afterActivating: activatedOwnApp)
        }
        let previousScreens = usableScreens
        if measureHold() != isHeld {
            refresh(waiting: model.pendingAlerts.map(\.id), enabled: model.settings.showAlerts)
        } else if previousScreens != usableScreens, let panel, panel.isVisible,
                  !AlertPanelPolicy.isOnOpenScreen(panel.frame, usableScreens.map(\.frame)) {
            placeOnScreen(panel)
        }
        refreshBubble()
    }


    private func createPanel() -> AlertPanel {
        let window = AlertPanel.make(width: ConnectionAlertView.cardWidth,
                                     level: AlertPanelPolicy.level(editingAlert: model.ruleEditorRequest?.alert != nil))
        let content = ConnectionAlertView(titlebar: window.titlebar) { [weak self] size in
            DispatchQueue.main.async { self?.cardResized(to: size) }
        }
        let host = NSHostingController(rootView: content.followsAppAppearance().environment(model))
        host.sizingOptions = []
        window.contentViewController = host
        window.observeOwnEvents()
        window.onClose = { [weak self] in
            guard let self else { return }
            putAside = Set(model.pendingAlerts.map(\.id))
            showsOnceSized = false
            Task { @MainActor in self.refreshBubble() }
        }
        window.onMinimizeChange = { [weak self] in
            Task { @MainActor in self?.refreshBubble() }
        }
        panel = window
        return window
    }

    private func placeOnScreen(_ window: AlertPanel) {
        let screens = usableScreens.isEmpty ? NSScreen.screens : usableScreens
        let size = window.frame.size
        if let dropped = window.userTopLeft {
            let frame = NSRect(x: dropped.x, y: dropped.y - size.height, width: size.width, height: size.height)
            if AlertPanelPolicy.isOnOpenScreen(frame, screens.map(\.frame)) {
                window.place { window.setFrameTopLeftPoint(dropped) }
                return
            }
        }
        let pointer = NSEvent.mouseLocation
        guard let target = screens.first(where: { NSMouseInRect(pointer, $0.frame, false) }) ?? screens.first else { return }
        let corner = AlertPanelPolicy.alertTopLeft(size: size, in: target.visibleFrame)
        window.place { window.setFrameTopLeftPoint(corner) }
    }

    private func cardResized(to size: CGSize) {
        guard let panel, Self.isUsable(size) else { return }
        if panel.isVisible {
            panel.fitContent(to: size)
        } else if showsOnceSized {
            present(panel, size: size)
        }
    }

    private static func isUsable(_ size: CGSize) -> Bool { size.width >= 1 && size.height >= 1 }
}
