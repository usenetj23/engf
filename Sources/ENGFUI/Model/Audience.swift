import AppKit
import CoreGraphics
import ENGFCore

enum Audience: Equatable {
    case window
    case menuBar
    case nobody

    static let unseenSeconds = 10

    static func current(isScreenOff: Bool, hasWindowOnScreen: Bool) -> Audience {
        if isScreenOff { return .nobody }
        return hasWindowOnScreen ? .window : .menuBar
    }

    static func current() -> Audience {
        guard !isScreenOff, let app = NSApp else { return isScreenOff ? .nobody : .window }
        let shown = app.windows.filter { $0.isVisible && $0.occlusionState.contains(.visible) && $0.className != "NSStatusBarWindow" }
        if !app.isActive, !shown.isEmpty, shown.allSatisfy({ $0.level == .normal }) {
            let stack = StackedWindow.all()
            return current(isScreenOff: false, hasWindowOnScreen: shown.contains { !StackedWindow.isCovered($0.windowNumber, in: stack) })
        }
        return current(isScreenOff: false, hasWindowOnScreen: !shown.isEmpty)
    }

    private static var isScreenOff: Bool {
        if CGDisplayIsAsleep(CGMainDisplayID()) != 0 { return true }
        let session = CGSessionCopyCurrentDictionary() as? [String: Any]
        return session?["CGSSessionScreenIsLocked"] as? Bool ?? false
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
        guard audienceObservers.isEmpty else { return }
        currentAudience = { Audience.current() }
        audienceObservers = [NSWindow.didChangeOcclusionStateNotification, NSApplication.didBecomeActiveNotification].map {
            NotificationCenter.default.addObserver(forName: $0, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.updateAudience() }
            }
        }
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
