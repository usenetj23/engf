import Foundation


public enum ConnectionRateMode: String, Sendable, Codable, CaseIterable, Hashable {
    case off, warn, block

    public var title: String {
        switch self {
        case .off: "Off"
        case .warn: "Warn"
        case .block: "Block"
        }
    }
}

public struct ConnectionRatePolicy: Sendable, Codable, Hashable {
    public static let connectionRange = 10...10_000
    public static let windowSeconds = [10, 30, 60, 300]
    public static let blockMinutesRange = 1...1_440
    public static let defaultConnections = 300
    public static let defaultWindow = 60
    public static let defaultBlockMinutes = 10

    public var mode: ConnectionRateMode
    public var maxConnections: Int
    public var windowSeconds: Int
    public var blockMinutes: Int
    public var detectsScans: Bool

    public init(mode: ConnectionRateMode = .off, maxConnections: Int = defaultConnections, windowSeconds: Int = defaultWindow,
                blockMinutes: Int = defaultBlockMinutes, detectsScans: Bool = false) {
        self.mode = mode
        self.maxConnections = min(max(maxConnections, Self.connectionRange.lowerBound), Self.connectionRange.upperBound)
        self.windowSeconds = Self.windowSeconds.contains(windowSeconds) ? windowSeconds : Self.defaultWindow
        self.blockMinutes = min(max(blockMinutes, Self.blockMinutesRange.lowerBound), Self.blockMinutesRange.upperBound)
        self.detectsScans = detectsScans
    }

    private enum CodingKeys: String, CodingKey { case mode, maxConnections, windowSeconds, blockMinutes, detectsScans }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(mode: (try? c.decodeIfPresent(ConnectionRateMode.self, forKey: .mode)) ?? .off,
                  maxConnections: try c.decodeIfPresent(Int.self, forKey: .maxConnections) ?? Self.defaultConnections,
                  windowSeconds: try c.decodeIfPresent(Int.self, forKey: .windowSeconds) ?? Self.defaultWindow,
                  blockMinutes: try c.decodeIfPresent(Int.self, forKey: .blockMinutes) ?? Self.defaultBlockMinutes,
                  detectsScans: try c.decodeIfPresent(Bool.self, forKey: .detectsScans) ?? false)
    }

    public var isActive: Bool { mode != .off || detectsScans }
}

public struct ConnectionRateFinding: Sendable, Hashable {
    public enum Kind: String, Sendable, Hashable { case rate, portScan, hostSweep }

    public var kind: Kind
    public var appID: String
    public var subject: String
    public var count: Int
    public var port: UInt16?
    public var topHost: String?
    public var topHostCount: Int
}

public struct ConnectionRateTracker: Sendable {
    public static let maxApps = 256
    public static let maxEventsPerApp = 4_096
    public static let scanWindow: TimeInterval = 30
    public static let scanPorts = 20
    public static let sweepHosts = 24
    public static let busyPorts: Set<UInt16> = [53, 80, 443, 853, 8_080, 8_443]

    private struct Event: Sendable {
        var time: Date
        var ip: String
        var port: UInt16
        var count: Int
    }

    private var events: [String: [Event]] = [:]

    public init() {}

    public var trackedApps: Int { events.count }

    public mutating func observe(app: String, ip: String, port: UInt16, count: Int = 1, at time: Date) {
        guard count > 0 else { return }
        if events[app] == nil, events.count >= Self.maxApps { evictQuietest() }
        var list = events[app] ?? []
        list.append(Event(time: time, ip: ip, port: port, count: count))
        if list.count > Self.maxEventsPerApp { list.removeFirst(list.count - Self.maxEventsPerApp) }
        events[app] = list
    }

    public mutating func evaluate(app: String, policy: ConnectionRatePolicy, now: Date) -> [ConnectionRateFinding] {
        guard policy.isActive, var list = events[app] else { return [] }
        let longest = max(TimeInterval(policy.windowSeconds), Self.scanWindow)
        list.removeAll { $0.time < now.addingTimeInterval(-longest) || $0.time > now }
        var found: [ConnectionRateFinding] = []
        if policy.mode != .off {
            let cutoff = now.addingTimeInterval(-TimeInterval(policy.windowSeconds))
            let inWindow = list.filter { $0.time >= cutoff }
            let total = inWindow.reduce(0) { $0 + $1.count }
            if total > policy.maxConnections {
                var perHost: [String: Int] = [:]
                for e in inWindow { perHost[e.ip, default: 0] += e.count }
                let top = perHost.max { ($0.value, $1.key) < ($1.value, $0.key) }
                found.append(ConnectionRateFinding(kind: .rate, appID: app, subject: top?.key ?? "", count: total, port: nil,
                                                   topHost: top?.key, topHostCount: top?.value ?? 0))
                list.removeAll { $0.time >= cutoff }
            }
        }
        if policy.detectsScans {
            found += scans(app: app, in: &list, now: now)
        }
        if list.isEmpty { events[app] = nil } else { events[app] = list }
        return found
    }

    private func scans(app: String, in list: inout [Event], now: Date) -> [ConnectionRateFinding] {
        let cutoff = now.addingTimeInterval(-Self.scanWindow)
        let recent = list.filter { $0.time >= cutoff }
        var found: [ConnectionRateFinding] = []
        var portsByHost: [String: Set<UInt16>] = [:]
        var hostsBySweep: [SweepKey: Set<String>] = [:]
        let controlled = Set(recent.filter { Self.ftpControlPorts.contains($0.port) }.map(\.ip))
        var highPorts: [String: Set<UInt16>] = [:]
        for e in recent where e.port >= 1024 && controlled.contains(e.ip) { highPorts[e.ip, default: []].insert(e.port) }
        let ftpServers = controlled.filter { (highPorts[$0]?.count ?? 0) <= Self.ftpDataPorts }
        for e in recent {
            if e.port >= 1024, ftpServers.contains(e.ip) { continue }
            portsByHost[e.ip, default: []].insert(e.port)
            if let subnet = Self.subnet(of: e.ip) { hostsBySweep[SweepKey(subnet: subnet, port: e.port), default: []].insert(e.ip) }
        }
        for (host, ports) in portsByHost.sorted(by: { $0.key < $1.key }) where ports.count >= Self.scanPorts {
            found.append(ConnectionRateFinding(kind: .portScan, appID: app, subject: host, count: ports.count, port: nil,
                                               topHost: nil, topHostCount: 0))
            list.removeAll { $0.ip == host && $0.time >= cutoff }
        }
        for (key, hosts) in hostsBySweep.sorted(by: { ($0.key.subnet, $0.key.port) < ($1.key.subnet, $1.key.port) })
        where hosts.count >= Self.sweepThreshold(port: key.port) {
            found.append(ConnectionRateFinding(kind: .hostSweep, appID: app, subject: key.subnet, count: hosts.count, port: key.port,
                                               topHost: nil, topHostCount: 0))
            list.removeAll { $0.port == key.port && hosts.contains($0.ip) && $0.time >= cutoff }
        }
        return found
    }

    static let ftpControlPorts: Set<UInt16> = [21, 990]
    static let ftpDataPorts = 256

    private struct SweepKey: Hashable { var subnet: String; var port: UInt16 }

    public static func sweepThreshold(port: UInt16) -> Int { busyPorts.contains(port) ? sweepHosts * 3 : sweepHosts }

    public static func subnet(of ip: String) -> String? {
        guard let address = IPAddress(ip), !address.isLoopback, !address.isMulticast, !address.isBroadcast else { return nil }
        let keep = address.isIPv4 ? 3 : 8
        var bytes = Array(address.bytes.prefix(keep))
        bytes += [UInt8](repeating: 0, count: address.bytes.count - keep)
        let network = IPAddress(rawBytes: bytes)
        return "\(network)/\(keep * 8)"
    }

    public static func counts(ip: String) -> Bool {
        guard let address = IPAddress(ip) else { return false }
        return !address.isLoopback && !address.isMulticast && !address.isBroadcast && !address.bytes.allSatisfy { $0 == 0 }
    }

    public mutating func forget(app: String) { events[app] = nil }
    public mutating func reset() { events = [:] }

    private mutating func evictQuietest() {
        guard let victim = events.min(by: { ($0.value.last?.time ?? .distantPast, $0.key) < ($1.value.last?.time ?? .distantPast, $1.key) })?.key else { return }
        events[victim] = nil
    }
}
