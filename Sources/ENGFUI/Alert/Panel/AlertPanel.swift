import AppKit

final class AlertPanel: NSPanel {
    static var windowTitle: String { tr("eNGF connection alert") }

    private(set) var isPlacing = false
    private(set) var userTopLeft: NSPoint?
    var onClose: () -> Void = {}
    var onMinimizeChange: () -> Void = {}
    private var observers: [NSObjectProtocol] = []

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }

    override func cancelOperation(_ sender: Any?) {}

    static func make(width: CGFloat, level: NSWindow.Level) -> AlertPanel {
        let panel = AlertPanel(contentRect: NSRect(x: 0, y: 0, width: width, height: 400),
                               styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView, .nonactivatingPanel],
                               backing: .buffered, defer: true)
        panel.title = windowTitle
        panel.setAccessibilityLabel(windowTitle)
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.isFloatingPanel = true
        panel.level = level
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.becomesKeyOnlyIfNeeded = false
        panel.isMovableByWindowBackground = true
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        return panel
    }

    var titlebar: AlertTitlebar {
        AlertTitlebar(height: frame.height - contentLayoutRect.height,
                      buttonsMaxX: standardWindowButton(.zoomButton)?.frame.maxX ?? AlertTitlebar.standard.buttonsMaxX)
    }

    func place(_ change: () -> Void) {
        isPlacing = true
        change()
        isPlacing = false
    }

    func fitContent(to size: CGSize) {
        let content = contentRect(forFrameRect: frame)
        let tolerance: CGFloat = 0.5
        guard abs(content.width - size.width) >= tolerance || abs(content.height - size.height) >= tolerance else { return }
        let top = frame.maxY
        var resized = frameRect(forContentRect: NSRect(origin: content.origin, size: size))
        resized.origin.y = top - resized.height
        place { setFrame(resized, display: true) }
    }

    func observeOwnEvents() {
        let center = NotificationCenter.default
        observers.append(center.addObserver(forName: NSWindow.didMoveNotification, object: self, queue: nil) { [weak self] _ in
            MainActor.assumeIsolated { self?.rememberUserMove() }
        })
        observers.append(center.addObserver(forName: NSWindow.willCloseNotification, object: self, queue: nil) { [weak self] _ in
            MainActor.assumeIsolated { self?.onClose() }
        })
        for name in [NSWindow.didMiniaturizeNotification, NSWindow.didDeminiaturizeNotification] {
            observers.append(center.addObserver(forName: name, object: self, queue: nil) { [weak self] _ in
                MainActor.assumeIsolated { self?.onMinimizeChange() }
            })
        }
    }

    private func rememberUserMove() {
        guard !isPlacing else { return }
        userTopLeft = NSPoint(x: frame.minX, y: frame.maxY)
    }
}
