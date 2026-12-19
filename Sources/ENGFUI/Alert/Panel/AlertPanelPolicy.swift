import AppKit

nonisolated enum AlertPanelPolicy {
    static func showsBubble(waiting: Int, enabled: Bool, minimized: Bool, closedByUser: Bool) -> Bool {
        guard enabled, waiting > 0 else { return false }
        return minimized || closedByUser
    }

    static func holds(fullScreen: Bool, anyDisplayFree: Bool, askedFor: Bool) -> Bool {
        guard fullScreen, !askedFor else { return false }
        return !anyDisplayFree
    }

    static func keepsRequest(_ asked: Bool, fullScreen: Bool, appIsActive: Bool) -> Bool {
        guard asked else { return false }
        return fullScreen || appIsActive
    }

    static func keepsRequest(_ asked: Bool, afterActivating activatedOwnApp: Bool) -> Bool {
        guard asked else { return false }
        return activatedOwnApp
    }

    static func isOnOpenScreen(_ frame: NSRect, _ open: [NSRect]) -> Bool {
        let centre = NSPoint(x: frame.midX, y: frame.midY)
        return open.contains { NSMouseInRect(centre, $0, false) }
    }

    static func level(editingAlert: Bool) -> NSWindow.Level {
        guard editingAlert else { return .modalPanel }
        return .floating
    }

    static func reopens(waiting: [UUID], closed: Set<UUID>) -> Bool {
        !Set(waiting).isSubset(of: closed)
    }

    static func takesKeyboard(appIsActive: Bool, typingInOwnTextField: Bool) -> Bool {
        guard appIsActive else { return false }
        return !typingInOwnTextField
    }

    static func alertTopLeft(size: NSSize, in visible: NSRect) -> NSPoint {
        let spare = Swift.max(0, visible.height - size.height)
        let left = visible.midX - size.width / 2
        let top = visible.maxY - spare * 0.3
        return NSPoint(x: left.rounded(), y: top.rounded())
    }
}
