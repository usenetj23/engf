import Foundation


public enum PresenceClass: String, Sendable, Codable, Hashable, CaseIterable {
    case unknown, interactive, ambient, unattended

    public var title: String {
        switch self {
        case .unknown: "Unknown"
        case .interactive: "Interactive"
        case .ambient: "Ambient"
        case .unattended: "Unattended"
        }
    }
}

public struct IdleWindow: Sendable, Codable, Hashable, Comparable {
    public let start: Date
    public let end: Date

    public init(start: Date, end: Date) { self.start = start; self.end = end }

    public var duration: TimeInterval { max(0, end.timeIntervalSince(start)) }

    public static func ending(at now: Date, idleSeconds: TimeInterval) -> IdleWindow {
        IdleWindow(start: now.addingTimeInterval(-idleSeconds), end: now)
    }

    public func contains(_ moment: Date) -> Bool { moment >= start && moment <= end }

    public func idle(at moment: Date) -> TimeInterval { max(0, moment.timeIntervalSince(start)) }

    public func overlaps(_ other: IdleWindow) -> Bool { start <= other.end && other.start <= end }

    public func merged(with other: IdleWindow) -> IdleWindow {
        IdleWindow(start: min(start, other.start), end: max(end, other.end))
    }

    public static func < (lhs: IdleWindow, rhs: IdleWindow) -> Bool {
        lhs.start == rhs.start ? lhs.end < rhs.end : lhs.start < rhs.start
    }
}

public struct UnattendedEgress: Sendable, Hashable {
    public let process: String
    public let host: String
    public let bytesOut: UInt64
    public let idleWindowStart: Date
    public let idleWindowEnd: Date
    public let idleSeconds: TimeInterval
    public let severity: AlertSeverity
    public let endpoints: [String]

    public init(process: String, host: String, bytesOut: UInt64, idleWindowStart: Date,
                idleWindowEnd: Date, idleSeconds: TimeInterval, severity: AlertSeverity, endpoints: [String]) {
        self.process = process; self.host = host; self.bytesOut = bytesOut
        self.idleWindowStart = idleWindowStart; self.idleWindowEnd = idleWindowEnd
        self.idleSeconds = idleSeconds; self.severity = severity; self.endpoints = endpoints
    }

    public var megabytes: Double { Double(bytesOut) / (1024 * 1024) }

    public var message: String {
        String(format: "%@ sent %.1f MB to %@ while you were away (%.0f min without input). ",
               process, megabytes, host, idleSeconds / 60)
        + "Legitimate tools fire when you type, this did not. "
        + "Presence is evidence, not verdict: confirm or dismiss."
    }
}

public final class PresenceGate: @unchecked Sendable {
    public static let interactiveSeconds: TimeInterval = 30
    public static let ambientSeconds: TimeInterval = 300
    public static let defaultMinimumBytesOut: UInt64 = 1_048_576
    public static let defaultCriticalBytesOut: UInt64 = 50 * 1_048_576
    public static let defaultCooldown: TimeInterval = 3600

    private let lock = NSLock()
    private var windows: [IdleWindow] = []
    private var dedupeKeys: [String: Date] = [:]
    private var lastReported: [String: Date] = [:]

    private let minimumBytesOut: UInt64
    private let criticalBytesOut: UInt64
    private let cooldown: TimeInterval
    private let minimumRecordedIdle: TimeInterval
    private let retention: TimeInterval
    private static let maxWindows = 512

    public init(minimumBytesOut: UInt64 = PresenceGate.defaultMinimumBytesOut,
                criticalBytesOut: UInt64 = PresenceGate.defaultCriticalBytesOut,
                cooldown: TimeInterval = PresenceGate.defaultCooldown,
                minimumRecordedIdle: TimeInterval = PresenceGate.ambientSeconds,
                retention: TimeInterval = 86_400) {
        self.minimumBytesOut = minimumBytesOut
        self.criticalBytesOut = max(criticalBytesOut, minimumBytesOut)
        self.cooldown = cooldown
        self.minimumRecordedIdle = minimumRecordedIdle
        self.retention = retention
    }

    public static func classify(idleSeconds: TimeInterval?) -> PresenceClass {
        guard let idle = idleSeconds, idle >= 0 else { return .unknown }
        if idle < PresenceGate.interactiveSeconds { return .interactive }
        if idle < PresenceGate.ambientSeconds { return .ambient }
        return .unattended
    }


    public func observe(idleSeconds: TimeInterval, at now: Date) {
        guard Self.classify(idleSeconds: idleSeconds) == .unattended else { return }
        recordIdle(start: now.addingTimeInterval(-idleSeconds), end: now)
    }

    public func recordIdle(start: Date, end: Date) {
        guard end > start else { return }
        lock.withLock {
            let incoming = IdleWindow(start: start, end: end)
            var merged: [IdleWindow] = []
            var absorbed = incoming
            for window in windows where window.overlaps(incoming) { absorbed = absorbed.merged(with: window) }
            merged = windows.filter { !$0.overlaps(incoming) }
            merged.append(absorbed)
            merged.sort()
            if merged.count > Self.maxWindows { merged.removeFirst(merged.count - Self.maxWindows) }
            windows = merged
            pruneLocked(before: end.addingTimeInterval(-retention))
        }
    }

    public var idleWindows: [IdleWindow] { lock.withLock { windows } }

    public func prune(before cutoff: Date) { lock.withLock { pruneLocked(before: cutoff) } }

    private func pruneLocked(before cutoff: Date) {
        windows.removeAll { $0.end < cutoff }
        dedupeKeys = dedupeKeys.filter { $0.value >= cutoff }
        lastReported = lastReported.filter { $0.value >= cutoff }
    }

    public func reset() {
        lock.withLock {
            windows.removeAll(); dedupeKeys.removeAll(); lastReported.removeAll()
        }
    }

    public func reset(process: String) {
        let prefix = Self.dedupePrefix(process)
        lock.withLock {
            dedupeKeys = dedupeKeys.filter { !$0.key.hasPrefix(prefix) }
            lastReported = lastReported.filter { !$0.key.hasPrefix(prefix) }
        }
    }


    static func isRemoteOutgoing(_ c: Connection) -> Bool {
        guard c.direction == .outgoing, !c.endpoint.ip.isEmpty else { return false }
        return !(c.endpoint.geo?.isLocal == true || c.endpoint.onLocalSubnet == true
                 || IPAddress(c.endpoint.ip)?.isLocalNetwork == true)
    }

    public func egressHits(in connections: [Connection], now: Date) -> [UnattendedEgress] {
        var hits: [UnattendedEgress] = []
        lock.withLock {
            pruneLocked(before: now.addingTimeInterval(-retention))
            guard !windows.isEmpty else { return }

            struct Acc {
                var bytesOut: UInt64 = 0
                var window: IdleWindow?
                var endpoints: Set<String> = []
                var lastSeen = Date.distantPast
            }
            var pairs: [String: Acc] = [:]
            for c in connections where Self.isRemoteOutgoing(c) {
                guard let window = windows.first(where: { $0.contains(c.lastSeen) }) else { continue }
                let host = c.endpoint.displayHost
                let key = "\(c.app.name.lowercased())|\(host)"
                var acc = pairs[key] ?? Acc()
                acc.bytesOut += c.bytesSent
                acc.endpoints.insert(c.endpoint.portAndProtocol)
                acc.lastSeen = max(acc.lastSeen, c.lastSeen)
                if acc.window == nil || (acc.window!.duration < window.duration) { acc.window = window }
                pairs[key] = acc
            }

            for key in pairs.keys.sorted() {
                guard let acc = pairs[key], let window = acc.window, acc.bytesOut >= minimumBytesOut else { continue }
                let day = Self.dayKey(acc.lastSeen)
                let dedupe = "\(key)|\(day)"
                if dedupeKeys[dedupe] != nil { continue }
                if let reported = lastReported[key], now.timeIntervalSince(reported) < cooldown { continue }
                dedupeKeys[dedupe] = now
                lastReported[key] = now
                hits.append(UnattendedEgress(
                    process: processName(of: key, in: connections),
                    host: Self.host(of: key),
                    bytesOut: acc.bytesOut,
                    idleWindowStart: window.start,
                    idleWindowEnd: window.end,
                    idleSeconds: window.idle(at: acc.lastSeen),
                    severity: acc.bytesOut >= criticalBytesOut ? .critical : .warning,
                    endpoints: acc.endpoints.sorted()))
            }
        }
        return hits.sorted {
            if $0.bytesOut != $1.bytesOut { return $0.bytesOut > $1.bytesOut }
            if $0.process != $1.process { return $0.process < $1.process }
            return $0.host < $1.host
        }
    }

    @discardableResult
    public func observe(connections: [Connection], idleSeconds: TimeInterval, at now: Date) -> [UnattendedEgress] {
        observe(idleSeconds: idleSeconds, at: now)
        return egressHits(in: connections, now: now)
    }

    public struct Status: Sendable, Hashable {
        public let windows: Int
        public let totalIdleSeconds: TimeInterval
        public let reported: Int
    }

    public var status: Status {
        lock.withLock {
            Status(windows: windows.count,
                   totalIdleSeconds: windows.reduce(0) { $0 + $1.duration },
                   reported: dedupeKeys.count)
        }
    }


    static func dayKey(_ at: Date) -> Int { Int(floor(at.timeIntervalSince1970 / 86_400)) }

    static func dedupePrefix(_ process: String) -> String { "\(process.lowercased())|" }

    private static func host(of key: String) -> String {
        String(key.split(separator: "|", maxSplits: 1, omittingEmptySubsequences: false).last ?? Substring(key))
    }

    private func processName(of key: String, in connections: [Connection]) -> String {
        let lower = key.split(separator: "|", maxSplits: 1).first.map(String.init) ?? key
        if let match = connections.first(where: { $0.app.name.lowercased() == lower })?.app.name { return match }
        return connections.first(where: { key.hasPrefix("\($0.app.name.lowercased())|") })?.app.name ?? lower
    }
}
