import Foundation
import Security

public struct FilterPause: Sendable, Codable, Hashable {
    public var until: Date?
    public var bootTime: Date

    public init(until: Date?, bootTime: Date = SystemBoot.time()) {
        self.until = until; self.bootTime = bootTime
    }

    public func isActive(at now: Date) -> Bool { until.map { now < $0 } ?? true }

    public func isSameBoot(_ current: Date = SystemBoot.time()) -> Bool { abs(current.timeIntervalSince(bootTime)) < 30 }

    public func isCurrent(at now: Date, boot: Date = SystemBoot.time()) -> Bool { isActive(at: now) && isSameBoot(boot) }
}

public enum LoginSession {
    public static func id() -> Int? {
        var session = SecuritySessionId(0)
        var attributes = SessionAttributeBits()
        guard SessionGetInfo(callerSecuritySession, &session, &attributes) == errSecSuccess else { return nil }
        return Int(session)
    }
}

public enum SystemBoot {
    public static func time() -> Date {
        var value = timeval()
        var size = MemoryLayout<timeval>.size
        if sysctlbyname("kern.boottime", &value, &size, nil, 0) == 0, value.tv_sec > 0 {
            return Date(timeIntervalSince1970: TimeInterval(value.tv_sec) + TimeInterval(value.tv_usec) / 1_000_000)
        }
        return Date(timeIntervalSinceNow: -ProcessInfo.processInfo.systemUptime)
    }
}
