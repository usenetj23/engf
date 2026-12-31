import Foundation


public enum PresenceClass: String, Sendable, Codable, Hashable, CaseIterable {
    case unknown, interactive, ambient, unattended

    public var title: String {
        switch self {
        case .unknown: tr("Unknown")
        case .interactive: tr("Interactive")
        case .ambient: tr("Ambient")
        case .unattended: tr("Unattended")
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
        [
            stored("\(process) sent \(String(format: "%.1f", megabytes)) MB to \(host) while you were away (\(String(format: "%.0f", idleSeconds / 60)) min without input)."),
            stored("Legitimate tools fire when you type, this did not."),
            stored("Presence is evidence, not verdict: confirm or dismiss."),
        ].joined(separator: " ")
    }
}

public final class PresenceGate: @unchecked Sendable {
    public static let interactiveSeconds: TimeInterval = 30
    public static let ambientSeconds: TimeInterval = 300
    public static let defaultMinimumBytesOut: UInt64 = 1_048_576
    public static let defaultCriticalBytesOut: UInt64 = 50 * 1_048_576
    public static let defaultCooldown: TimeInterval = 3600

    private let lock = NSLock()
    private let core: PresenceCore

    private let criticalBytesOut: UInt64
    private let minimumRecordedIdle: TimeInterval
    private let retention: TimeInterval
    public init(minimumBytesOut: UInt64 = PresenceGate.defaultMinimumBytesOut,
                criticalBytesOut: UInt64 = PresenceGate.defaultCriticalBytesOut,
                cooldown: TimeInterval = PresenceGate.defaultCooldown,
                minimumRecordedIdle: TimeInterval = PresenceGate.ambientSeconds,
                retention: TimeInterval = 86_400) {
        core = PresenceCore(fewestBytes: minimumBytesOut, cooldown: cooldown)
        self.criticalBytesOut = max(criticalBytesOut, minimumBytesOut)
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
        lock.withLock { core.record(IdleWindow(start: start, end: end), retention: retention) }
    }

    public var idleWindows: [IdleWindow] { lock.withLock { core.state.windows } }

    public func prune(before cutoff: Date) { lock.withLock { core.prune(before: cutoff) } }

    public func reset() { lock.withLock { core.reset() } }

    public func reset(process: String) { lock.withLock { core.reset(process: process) } }


    public func egressHits(in connections: [Connection], now: Date) -> [UnattendedEgress] {
        let uploads = lock.withLock {
            core.prune(before: now.addingTimeInterval(-retention))
            return core.uploads(in: connections, now: now)
        }
        let hits = uploads.map { upload in
            UnattendedEgress(process: Self.processName(of: upload.connection, in: connections), host: upload.connection.endpoint.displayHost,
                             bytesOut: upload.bytesOut, idleWindowStart: upload.window.start, idleWindowEnd: upload.window.end,
                             idleSeconds: upload.idleSeconds, severity: upload.bytesOut >= criticalBytesOut ? .critical : .warning,
                             endpoints: upload.endpoints)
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
            let (windows, reported) = core.state
            return Status(windows: windows.count, totalIdleSeconds: windows.reduce(0) { $0 + $1.duration }, reported: reported)
        }
    }

    private static func processName(of connection: Connection, in connections: [Connection]) -> String {
        let lower = connection.app.name.lowercased()
        return connections.first { $0.app.name.lowercased() == lower }?.app.name ?? connection.app.name
    }
}
