import AppKit

public enum VisibleModal {
    public static let level = NSWindow.Level(rawValue: NSWindow.Level.modalPanel.rawValue + 1)

    public static func prepare(_ window: NSWindow) {
        window.level = level
        window.hidesOnDeactivate = false
        window.collectionBehavior.insert(.moveToActiveSpace)
    }
}

public extension NSAlert {
    @discardableResult
    func runVisibly() -> NSApplication.ModalResponse {
        NSApp.activate()
        VisibleModal.prepare(window)
        return runModal()
    }
}

public extension NSSavePanel {
    func runVisibly() -> NSApplication.ModalResponse {
        NSApp.activate()
        VisibleModal.prepare(self)
        return runModal()
    }
}
