import Foundation
import Security

public struct FilterPause: Sendable, Codable, Hashable {
    public var until: Date?
    public var bootTime: Date

    private static let bootTolerance: TimeInterval = 30

    public init(until: Date?, bootTime: Date = SystemBoot.time()) { (self.until, self.bootTime) = (until, bootTime) }

    public func isActive(at now: Date) -> Bool {
        guard let until else { return true }
        return now < until
    }

    public func isSameBoot(_ current: Date = SystemBoot.time()) -> Bool { abs(current.timeIntervalSince(bootTime)) < Self.bootTolerance }

    public func isCurrent(at now: Date, boot: Date = SystemBoot.time()) -> Bool { isActive(at: now) && isSameBoot(boot) }
}

public enum LoginSession {
    public static func id() -> Int? {
        var session = SecuritySessionId(0)
        var attributes = SessionAttributeBits()
        let status = SessionGetInfo(callerSecuritySession, &session, &attributes)
        return status == errSecSuccess ? Int(session) : nil
    }
}

public enum SystemBoot {
    public static func time() -> Date {
        var boot = timeval()
        var length = MemoryLayout<timeval>.size
        guard sysctlbyname("kern.boottime", &boot, &length, nil, 0) == 0, boot.tv_sec > 0 else {
            return Date(timeIntervalSinceNow: -ProcessInfo.processInfo.systemUptime)
        }
        return Date(timeIntervalSince1970: Double(boot.tv_sec) + Double(boot.tv_usec) / 1_000_000)
    }
}
