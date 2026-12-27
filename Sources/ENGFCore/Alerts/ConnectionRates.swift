import ENGFRust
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

    var strictness: Int {
        switch self {
        case .off: 0
        case .warn: 1
        case .block: 2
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

    func isLooser(than other: ConnectionRatePolicy) -> Bool {
        guard other.mode != .off else { return false }
        return mode.strictness < other.mode.strictness
            || maxConnections * other.windowSeconds > other.maxConnections * windowSeconds
            || (other.mode == .block && blockMinutes < other.blockMinutes)
    }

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
    static let ftpControlPorts: Set<UInt16> = [21, 990]
    static let ftpDataPorts = 256

    private var counts = Counts()

    public init() {}

    private mutating func own() -> OpaquePointer {
        if !isKnownUniquelyReferenced(&counts) { counts = Counts(copying: counts) }
        return counts.handle
    }

    public var trackedApps: Int { engf_detect_rates_programs(counts.handle) }

    public mutating func observe(app: String, ip: String, port: UInt16, count: Int = 1, at time: Date) {
        guard count > 0 else { return }
        var network = EngfDetectNetwork()
        let bytes = Self.network(of: ip) ?? []
        network.length = UInt8(clamping: bytes.count)
        withUnsafeMutableBytes(of: &network.bytes) { $0.copyBytes(from: bytes.prefix($0.count)) }
        let handle = own()
        app.withCanonicalUTF8 { app in
            ip.withCanonicalUTF8 { ip in
                engf_detect_rates_observe(handle, app.baseAddress, app.count, ip.baseAddress, ip.count, network, port, UInt64(count),
                                          time.timeIntervalSinceReferenceDate)
            }
        }
    }

    public mutating func evaluate(app: String, policy: ConnectionRatePolicy, now: Date) -> [ConnectionRateFinding] {
        guard policy.isActive else { return [] }
        let handle = own()
        let choices = EngfDetectRatePolicy(connections: Int64(policy.maxConnections), seconds: TimeInterval(policy.windowSeconds),
                                           counts_rate: policy.mode != .off, detects_scans: policy.detectsScans)
        let count = app.withCanonicalUTF8 {
            engf_detect_rates_evaluate(handle, $0.baseAddress, $0.count, choices, now.timeIntervalSinceReferenceDate)
        }
        let found = (0 ..< count).map { finding($0, app: app) }
        return found.filter { $0.kind != .hostSweep }
            + found.filter { $0.kind == .hostSweep }.sorted { ($0.subject, $0.port ?? 0) < ($1.subject, $1.port ?? 0) }
    }

    private func finding(_ index: Int, app: String) -> ConnectionRateFinding {
        var found = EngfDetectRateFinding()
        let host = String(copying: 64) { engf_detect_rates_found(counts.handle, index, &found, $0.baseAddress, $0.count) }
        let count = Int(clamping: found.count)
        switch found.kind {
        case 0: return ConnectionRateFinding(kind: .rate, appID: app, subject: host, count: count, port: nil,
                                             topHost: found.host_count > 0 ? host : nil, topHostCount: Int(clamping: found.host_count))
        case 1: return ConnectionRateFinding(kind: .portScan, appID: app, subject: host, count: count, port: nil, topHost: nil, topHostCount: 0)
        default:
            let network = withUnsafeBytes(of: found.network.bytes) { Array($0.prefix(Int(found.network.length))) }
            return ConnectionRateFinding(kind: .hostSweep, appID: app, subject: Self.text(network: network), count: count, port: found.port,
                                         topHost: nil, topHostCount: 0)
        }
    }

    public static func subnet(of ip: String) -> String? { network(of: ip).map(text) }

    private static func network(of ip: String) -> [UInt8]? {
        guard let address = IPAddress(ip), !address.isLoopback, !address.isMulticast, !address.isBroadcast else { return nil }
        return Array(address.bytes.prefix(address.isIPv4 ? 3 : 8))
    }

    private static func text(network: [UInt8]) -> String {
        let length = network.count == 3 ? 4 : 16
        return "\(IPAddress(rawBytes: network + [UInt8](repeating: 0, count: length - network.count)))/\(network.count * 8)"
    }

    public static func counts(ip: String) -> Bool {
        guard let address = IPAddress(ip) else { return false }
        return !address.isLoopback && !address.isMulticast && !address.isBroadcast && !address.bytes.allSatisfy { $0 == 0 }
    }

    public mutating func forget(app: String) {
        let handle = own()
        app.withCanonicalUTF8 { engf_detect_rates_forget(handle, $0.baseAddress, $0.count) }
    }

    public mutating func reset() { engf_detect_rates_clear(own()) }

    private final class Counts: @unchecked Sendable {
        let handle: OpaquePointer

        init() {
            handle = Array(ConnectionRateTracker.busyPorts).withUnsafeBufferPointer { busy in
                Array(ConnectionRateTracker.ftpControlPorts).withUnsafeBufferPointer { ftp in
                    engf_detect_rates_new(EngfDetectRateLimits(
                        programs: ConnectionRateTracker.maxApps, events: ConnectionRateTracker.maxEventsPerApp,
                        scan_seconds: ConnectionRateTracker.scanWindow, scan_ports: ConnectionRateTracker.scanPorts,
                        sweep_hosts: ConnectionRateTracker.sweepHosts, ftp_data_ports: ConnectionRateTracker.ftpDataPorts,
                        busy_ports: busy.baseAddress, busy_port_count: busy.count,
                        ftp_control_ports: ftp.baseAddress, ftp_control_port_count: ftp.count))
                }
            }
        }

        init(copying other: Counts) { handle = engf_detect_rates_copy(other.handle)! }
        deinit { engf_detect_rates_free(handle) }
    }
}
