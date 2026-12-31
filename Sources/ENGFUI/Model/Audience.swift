import AppKit
import CoreGraphics
import ENGFCore

enum Audience: Equatable {
    case window
    case menuBar
    case nobody

    static let unseenSeconds = SecondWork.unseenSeconds

    static func current(isScreenOff: Bool, hasWindowOnScreen: Bool) -> Audience {
        if isScreenOff { return .nobody }
        return hasWindowOnScreen ? .window : .menuBar
    }

    static func isMenuBarItem(_ frame: CGRect, on screen: CGRect, thickness: CGFloat) -> Bool {
        frame.height <= thickness + 1 && frame.minY >= screen.maxY - thickness - 1
    }
}

final class AudienceWatch: NSObject {
    static let recheckSeconds: TimeInterval = 10

    private var isScreenLocked: Bool
    private var isScreenAsleep: Bool
    private var covered: (value: Bool, at: Date)?
    private var changed: () -> Void = {}
    private var isStarted = false
    let clock: () -> Date

    init(clock: @escaping () -> Date = Date.init) {
        self.clock = clock
        let session = CGSessionCopyCurrentDictionary() as? [String: Any]
        isScreenLocked = session?["CGSSessionScreenIsLocked"] as? Bool ?? false
        isScreenAsleep = CGDisplayIsAsleep(CGMainDisplayID()) != 0
    }

    func start(changed: @escaping () -> Void) {
        guard !isStarted else { return }
        isStarted = true
        self.changed = changed
        let workspace = NSWorkspace.shared.notificationCenter, distributed = DistributedNotificationCenter.default()
        distributed.addObserver(self, selector: #selector(locked), name: Notification.Name("com.apple.screenIsLocked"), object: nil)
        distributed.addObserver(self, selector: #selector(unlocked), name: Notification.Name("com.apple.screenIsUnlocked"), object: nil)
        workspace.addObserver(self, selector: #selector(slept), name: NSWorkspace.screensDidSleepNotification, object: nil)
        workspace.addObserver(self, selector: #selector(woke), name: NSWorkspace.screensDidWakeNotification, object: nil)
        for name in [NSWorkspace.didActivateApplicationNotification, NSWorkspace.activeSpaceDidChangeNotification] {
            workspace.addObserver(self, selector: #selector(moved), name: name, object: nil)
        }
        for name in [NSWindow.didChangeOcclusionStateNotification, NSApplication.didBecomeActiveNotification, NSApplication.didResignActiveNotification] {
            NotificationCenter.default.addObserver(self, selector: #selector(moved), name: name, object: nil)
        }
    }

    deinit {
        DistributedNotificationCenter.default().removeObserver(self)
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        NotificationCenter.default.removeObserver(self)
    }

    @objc private func locked() { isScreenLocked = true; changed() }
    @objc private func unlocked() { isScreenLocked = false; changed() }
    @objc private func slept() { isScreenAsleep = true; changed() }
    @objc private func woke() { isScreenAsleep = false; changed() }
    @objc private func moved() { covered = nil; changed() }

    func current() -> Audience {
        guard !isScreenLocked, !isScreenAsleep else { return .nobody }
        guard let app = NSApp else { return .window }
        let shown = app.windows.filter { window in
            guard window.isVisible, window.occlusionState.contains(.visible) else { return false }
            guard let screen = window.screen else { return true }
            let strip = max(NSStatusBar.system.thickness, screen.frame.maxY - screen.visibleFrame.maxY)
            return !Audience.isMenuBarItem(window.frame, on: screen.frame, thickness: strip)
        }
        guard !app.isActive, !shown.isEmpty, shown.allSatisfy({ $0.level == .normal }) else {
            covered = nil
            return Audience.current(isScreenOff: false, hasWindowOnScreen: !shown.isEmpty)
        }
        let now = clock()
        if let covered, now.timeIntervalSince(covered.at) < Self.recheckSeconds, now >= covered.at {
            return Audience.current(isScreenOff: false, hasWindowOnScreen: !covered.value)
        }
        let stack = StackedWindow.all()
        let isCovered = !shown.contains { !StackedWindow.isCovered($0.windowNumber, in: stack) }
        covered = (isCovered, now)
        return Audience.current(isScreenOff: false, hasWindowOnScreen: !isCovered)
    }
}

struct StackedWindow {
    var number: Int
    var owner: Int
    var layer = 0
    var alpha = 1.0
    var frame: CGRect

    private static let cornerRadius: CGFloat = 30

    static func isCovered(_ number: Int, in stack: [StackedWindow]) -> Bool {
        guard let at = stack.firstIndex(where: { $0.number == number }) else { return false }
        let own = stack[at]
        return stack[..<at].contains { $0.owner != own.owner && $0.layer == own.layer && $0.alpha >= 1 && $0.frame.contains(own.frame)
            && !$0.frame.insetBy(dx: cornerRadius, dy: cornerRadius).contains(own.frame) }
    }

    static func isPartlyCovered(_ number: Int, part: CGRect? = nil, isOnOneScreen: Bool = true, in stack: [StackedWindow]) -> Bool {
        guard let at = stack.firstIndex(where: { $0.number == number }) else { return false }
        let own = stack[at], pointer = Int(CGWindowLevelForKey(.cursorWindow))
        return isCovered(number, in: stack) || stack[..<at].contains {
            $0.owner != own.owner && $0.layer < pointer && $0.alpha > 0 && $0.frame.intersects(part ?? own.frame) && !(isOnOneScreen && $0.frame.contains(own.frame))
        }
    }

    func part(_ inner: CGRect, of outer: CGRect) -> CGRect {
        CGRect(x: frame.minX + inner.minX - outer.minX, y: frame.minY + outer.maxY - inner.maxY, width: inner.width, height: inner.height)
    }

    static func all() -> [StackedWindow] {
        let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[CFString: Any]] ?? []
        return list.compactMap { window in
            guard let number = window[kCGWindowNumber] as? Int, let owner = window[kCGWindowOwnerPID] as? Int, let layer = window[kCGWindowLayer] as? Int,
                  let bounds = window[kCGWindowBounds] as? NSDictionary, let frame = CGRect(dictionaryRepresentation: bounds) else { return nil }
            return StackedWindow(number: number, owner: owner, layer: layer, alpha: window[kCGWindowAlpha] as? Double ?? 1, frame: frame)
        }
    }
}

extension AppModel {
    public func watchAudience() {
        guard audienceWatch == nil else { return }
        let watch = AudienceWatch()
        audienceWatch = watch
        currentAudience = { [weak watch] in watch?.current() ?? .window }
        watch.start { [weak self] in self?.updateAudience() }
    }

    func updateAudience() {
        let now = currentAudience()
        guard now != audience else { return }
        audience = now
        guard now == .window else { return }
        updateWindows()
        shownAgain &+= 1
    }

    func updateWindows() {
        refreshConnections()
        applyMatchCounts()
        let traffic = ruleTrafficSummary()
        if ruleTraffic != traffic {
            ruleTraffic = traffic
            publishTraffic()
        }
        let bucket = TrafficLedger.bucketStart(clock(), .tenSeconds)
        if bucket != tickedBucket { dataVersion &+= 1 }
        if dataVersion != tickedDataVersion {
            trafficRevision &+= 1
            tickedDataVersion = dataVersion; tickedBucket = bucket
        }
    }
}
