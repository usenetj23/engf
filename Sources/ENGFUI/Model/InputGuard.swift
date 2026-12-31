import AppKit

final class InputGuard {
    static let settingsWindow = NSUserInterfaceItemIdentifier("engf.settings")
    static let guardedAlert = NSUserInterfaceItemIdentifier("engf.guarded-alert")
    private static let freshness: TimeInterval = 3

    private var monitor: Any?
    private var lastHardware: TimeInterval = -.infinity
    private var isOn: () -> Bool = { false }
    var uptime: () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }

    func start(isOn: @escaping () -> Bool) {
        self.isOn = isOn
        guard monitor == nil else { return }
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .leftMouseUp, .rightMouseDown, .rightMouseUp,
                                                              .otherMouseDown, .otherMouseUp, .keyDown]) { [weak self] event in
            guard let self, self.isGuarded(event.window) else { return event }
            let sender = event.cgEvent?.getIntegerValueField(.eventSourceUnixProcessID)
            return self.admits(sender: sender) ? event : nil
        }
    }

    func admits(sender: Int64?) -> Bool {
        guard sender == 0 || sender == Int64(ProcessInfo.processInfo.processIdentifier) else { return !isOn() }
        lastHardware = uptime()
        return true
    }

    var allowsAction: Bool { !isOn() || uptime() - lastHardware < Self.freshness }

    func allows(pressByHand: Bool) -> Bool { !isOn() || pressByHand }

    private func isGuarded(_ window: NSWindow?) -> Bool {
        var next = window
        while let window = next {
            if window is AlertPanel || window.identifier == Self.settingsWindow || window.identifier == Self.guardedAlert { return true }
            next = window.sheetParent ?? window.parent
        }
        return false
    }
}
