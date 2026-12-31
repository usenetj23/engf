import Foundation
@testable import ENGFCore


struct ReferencePatternEventWindow: Sendable {
    let window: TimeInterval
    let maxStored: Int
    private(set) var events: [PatternFeed] = []

    init(window: TimeInterval, maxStored: Int) {
        self.window = window
        self.maxStored = maxStored
    }

    mutating func record(_ feed: PatternFeed, now: Date) {
        events.append(feed)
        let cutoff = now.addingTimeInterval(-window)
        events.removeAll { $0.ip == feed.ip && $0.timestamp < cutoff }
        let mine = events.indices.filter { events[$0].ip == feed.ip }
        for index in mine.prefix(max(0, mine.count - maxStored)).reversed() { events.remove(at: index) }
    }

    mutating func clear() {
        events.removeAll()
    }
}

struct ReferencePortScanDetector: Sendable {
    static let defaultWindow: TimeInterval = 60
    static let defaultMinDistinctPorts = 12
    static let defaultMaxStoredEvents = 4_096

    let window: TimeInterval
    let minDistinctPorts: Int
    let systemPortWeight: Int
    private var events: ReferencePatternEventWindow

    static let inboundThreshold = 10
    static let inboundSystemPortWeight = 3

    init(window: TimeInterval = ReferencePortScanDetector.defaultWindow,
                minDistinctPorts: Int = ReferencePortScanDetector.defaultMinDistinctPorts,
                maxStoredEvents: Int = ReferencePortScanDetector.defaultMaxStoredEvents,
                systemPortWeight: Int = 1) {
        self.window = window
        self.minDistinctPorts = minDistinctPorts
        self.systemPortWeight = systemPortWeight
        self.events = ReferencePatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    mutating func observe(ip: String, servicePort: UInt16, now: Date, count: Int = 1) -> ReferenceThreatPattern? {
        guard count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, servicePort: servicePort, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.timestamp.isAtMost(now) }
        let ports = Set(mine.map(\.servicePort))
        guard ports.reduce(0, { $0 + ($1 < 1_024 ? systemPortWeight : 1) }) >= minDistinctPorts else { return nil }
        return ReferenceThreatPattern(
            kind: .portScan,
            entity: ip,
            detail: "\(ports.count) distinct destination ports probed from \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: ports.count)
    }

    mutating func reset() {
        events.clear()
    }
}

struct ReferenceConnectionBurstDetector: Sendable {
    static let defaultWindow: TimeInterval = 60
    static let defaultMinConnections = 100
    static let defaultMaxStoredEvents = 4_096

    let window: TimeInterval
    let minConnections: Int
    private var events: ReferencePatternEventWindow

    init(window: TimeInterval = ReferenceConnectionBurstDetector.defaultWindow,
                minConnections: Int = ReferenceConnectionBurstDetector.defaultMinConnections,
                maxStoredEvents: Int = ReferenceConnectionBurstDetector.defaultMaxStoredEvents) {
        self.window = window
        self.minConnections = minConnections
        self.events = ReferencePatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    mutating func observe(ip: String, now: Date, count: Int = 1) -> ReferenceThreatPattern? {
        guard count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, servicePort: 0, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.timestamp.isAtMost(now) }
        let total = mine.reduce(0) { $0 + $1.count }
        guard total >= minConnections else { return nil }
        return ReferenceThreatPattern(
            kind: .connectionBurst,
            entity: ip,
            detail: "\(total) connections from \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: total)
    }

    mutating func reset() {
        events.clear()
    }
}

struct ReferenceBruteForceDetector: Sendable {
    static let defaultWindow: TimeInterval = 60
    static let defaultMinAttempts = 20
    static let defaultMaxStoredEvents = 4_096
    static let defaultPorts: Set<UInt16> = [22, 23, 3_389, 5_432, 3_306, 1_433]
    static let sshPort: UInt16 = 22

    static let inboundPorts: Set<UInt16> = defaultPorts.union([5_900])

    let window: TimeInterval
    let ports: Set<UInt16>
    let minAttempts: Int
    private var events: ReferencePatternEventWindow

    init(window: TimeInterval = ReferenceBruteForceDetector.defaultWindow,
                ports: Set<UInt16> = ReferenceBruteForceDetector.defaultPorts,
                minAttempts: Int = ReferenceBruteForceDetector.defaultMinAttempts,
                maxStoredEvents: Int = ReferenceBruteForceDetector.defaultMaxStoredEvents) {
        self.window = window
        self.ports = ports
        self.minAttempts = minAttempts
        self.events = ReferencePatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    mutating func observe(ip: String, servicePort: UInt16, now: Date, count: Int = 1) -> ReferenceThreatPattern? {
        guard ports.contains(servicePort), count > 0 else { return nil }
        let feed = PatternFeed(ip: ip, servicePort: servicePort, bytes: 0,
                               direction: .outgoing, timestamp: now, count: count)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.servicePort == servicePort && $0.timestamp.isAtMost(now) }
        let total = mine.reduce(0) { $0 + $1.count }
        guard total >= minAttempts else { return nil }
        var pattern = ReferenceThreatPattern(
            kind: .bruteForce,
            entity: ip,
            detail: "\(total) connection attempts to port \(servicePort) with \(ip) within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: total)
        pattern.servicePort = servicePort
        return pattern
    }

    mutating func reset() {
        events.clear()
    }
}

struct ReferenceExfiltrationDetector: Sendable {
    static let defaultWindow: TimeInterval = 60
    static let defaultMinBytes: UInt64 = 200 * 1_024 * 1_024
    static let defaultMaxStoredEvents = 4_096

    let window: TimeInterval
    let minBytes: UInt64
    private var events: ReferencePatternEventWindow

    init(window: TimeInterval = ReferenceExfiltrationDetector.defaultWindow,
                minBytes: UInt64 = ReferenceExfiltrationDetector.defaultMinBytes,
                maxStoredEvents: Int = ReferenceExfiltrationDetector.defaultMaxStoredEvents) {
        self.window = window
        self.minBytes = minBytes
        self.events = ReferencePatternEventWindow(window: window, maxStored: maxStoredEvents)
    }

    mutating func observe(ip: String, bytes: UInt64, direction: TrafficDirection, now: Date) -> ReferenceThreatPattern? {
        guard direction == .outgoing, bytes > 0 else { return nil }
        let feed = PatternFeed(ip: ip, servicePort: 0, bytes: bytes,
                               direction: direction, timestamp: now)
        events.record(feed, now: now)
        let mine = events.events.filter { $0.ip == ip && $0.direction == .outgoing && $0.timestamp.isAtMost(now) }
        let total = mine.reduce(UInt64(0)) { $0 &+ $1.bytes }
        guard total >= minBytes else { return nil }
        return ReferenceThreatPattern(
            kind: .exfiltrationBurst,
            entity: ip,
            detail: "\(Self.formatBytes(total)) sent from \(ip) across \(mine.count) outbound events within \(Int(window))s",
            firstSeen: mine.map(\.timestamp).min() ?? now,
            lastSeen: mine.map(\.timestamp).max() ?? now,
            occurrences: mine.count)
    }

    mutating func reset() {
        events.clear()
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        let mb = Double(bytes) / (1_024 * 1_024)
        return mb >= 100 ? String(format: "%.0f MB", mb) : String(format: "%.1f MB", mb)
    }
}

struct ReferenceConnectionRateTracker: Sendable {
    static let maxApps = 256
    static let maxEventsPerApp = 4_096
    static let scanWindow: TimeInterval = 30
    static let scanPorts = 20
    static let sweepHosts = 24
    static let busyPorts: Set<UInt16> = [53, 80, 443, 853, 8_080, 8_443]

    private struct Event: Sendable {
        var time: Date
        var ip: String
        var port: UInt16
        var count: Int
    }

    private var events: [String: [Event]] = [:]

    init() {}

    var trackedApps: Int { events.count }

    mutating func observe(app: String, ip: String, port: UInt16, count: Int = 1, at time: Date) {
        guard count > 0 else { return }
        if events[app] == nil, events.count >= Self.maxApps { evictQuietest() }
        var list = events[app] ?? []
        list.append(Event(time: time, ip: ip, port: port, count: count))
        if list.count > Self.maxEventsPerApp { list.removeFirst(list.count - Self.maxEventsPerApp) }
        events[app] = list
    }

    mutating func evaluate(app: String, policy: ConnectionRatePolicy, now: Date) -> [ConnectionRateFinding] {
        guard policy.isActive, var list = events[app] else { return [] }
        let longest = max(TimeInterval(policy.windowSeconds), Self.scanWindow)
        list.removeAll { $0.time < now.addingTimeInterval(-longest) || $0.time > now }
        var found: [ConnectionRateFinding] = []
        if policy.mode != .off {
            let cutoff = now.addingTimeInterval(-TimeInterval(policy.windowSeconds))
            let inWindow = list.filter { $0.time.isAtLeast(cutoff) }
            let total = inWindow.reduce(0) { $0 + $1.count }
            if total > policy.maxConnections {
                var perHost: [String: Int] = [:]
                for e in inWindow { perHost[e.ip, default: 0] += e.count }
                let top = perHost.max { ($0.value, $1.key) < ($1.value, $0.key) }
                found.append(ConnectionRateFinding(kind: .rate, appID: app, subject: top?.key ?? "", count: total, port: nil,
                                                   topHost: top?.key, topHostCount: top?.value ?? 0))
                list.removeAll { $0.time.isAtLeast(cutoff) }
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
        let recent = list.filter { $0.time.isAtLeast(cutoff) }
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
            list.removeAll { $0.ip == host && $0.time.isAtLeast(cutoff) }
        }
        for (key, hosts) in hostsBySweep.sorted(by: { ($0.key.subnet, $0.key.port) < ($1.key.subnet, $1.key.port) })
        where hosts.count >= Self.sweepThreshold(port: key.port) {
            found.append(ConnectionRateFinding(kind: .hostSweep, appID: app, subject: key.subnet, count: hosts.count, port: key.port,
                                               topHost: nil, topHostCount: 0))
            list.removeAll { $0.port == key.port && hosts.contains($0.ip) && $0.time.isAtLeast(cutoff) }
        }
        return found
    }

    static let ftpControlPorts: Set<UInt16> = [21, 990]
    static let ftpDataPorts = 256

    private struct SweepKey: Hashable { var subnet: String; var port: UInt16 }

    static func sweepThreshold(port: UInt16) -> Int { busyPorts.contains(port) ? sweepHosts * 3 : sweepHosts }

    static func subnet(of ip: String) -> String? {
        guard let address = IPAddress(ip), !address.isLoopback, !address.isMulticast, !address.isBroadcast else { return nil }
        let keep = address.isIPv4 ? 3 : 8
        var bytes = Array(address.bytes.prefix(keep))
        bytes += [UInt8](repeating: 0, count: address.bytes.count - keep)
        let network = IPAddress(rawBytes: bytes)
        return "\(network)/\(keep * 8)"
    }

    static func counts(ip: String) -> Bool {
        guard let address = IPAddress(ip) else { return false }
        return !address.isLoopback && !address.isMulticast && !address.isBroadcast && !address.bytes.allSatisfy { $0 == 0 }
    }

    mutating func forget(app: String) { events[app] = nil }
    mutating func reset() { events = [:] }

    private mutating func evictQuietest() {
        guard let victim = events.min(by: { ($0.value.last?.time ?? .distantPast, $0.key) < ($1.value.last?.time ?? .distantPast, $1.key) })?.key else { return }
        events[victim] = nil
    }
}

struct ReferenceFlowMetabolism {
    static let bufferCap = 500

    var flows: Int = 0
    var bytesOut: Int64 = 0
    var bytesIn: Int64 = 0
    var sizes: [Double] = []
    var gaps: [Double] = []
    var destinations: [String: Int] = [:]
    var destinationFlows: Int = 0

    mutating func addWindow(flows newFlows: Int, bytesOut out: Int64, bytesIn inbound: Int64,
                            destination: String, firstSeen: Date?, lastSeen: Date?,
                            previousLastSeen: Date?) {
        flows += max(0, newFlows)
        bytesOut += out
        bytesIn += inbound
        let newBytes = out + inbound

        if newFlows > 0 {
            destinations[destination, default: 0] += newFlows
            destinationFlows += newFlows
            if newBytes > 0 { sizes.append(Double(newBytes) / Double(newFlows)) }
        }

        if newFlows >= 1, let previousLastSeen, let lastSeen, lastSeen > previousLastSeen {
            let span = lastSeen.timeIntervalSince(previousLastSeen)
            gaps.append(newFlows == 1 ? span : span / Double(newFlows - 1))
        } else if newFlows >= 2, let firstSeen, let lastSeen, lastSeen > firstSeen {
            gaps.append(lastSeen.timeIntervalSince(firstSeen) / Double(newFlows - 1))
        }

        if sizes.count > Self.bufferCap { sizes.removeFirst(Self.bufferCap / 2) }
        if gaps.count > Self.bufferCap { gaps.removeFirst(Self.bufferCap / 2) }
    }

    func profile() -> FlowDNA {
        let ratio = Double(bytesOut) / Double(max(1, bytesIn))
        return FlowDNA(meanFlowBytes: sizes.reduce(0, +) / Double(max(1, sizes.count)),
                       rhythmCV: Self.coefficientOfVariation(gaps),
                       outInRatio: ratio,
                       logOutInRatio: log10(max(1e-3, ratio)),
                       destEntropy: weightedEntropy(),
                       flows: flows, bytesOut: bytesOut, bytesIn: bytesIn)
    }

    static func coefficientOfVariation(_ values: [Double]) -> Double {
        guard values.count >= 2 else { return 0 }
        let mean = values.reduce(0, +) / Double(values.count)
        guard mean != 0 else { return 0 }
        let variance = values.reduce(0) { $0 + ($1 - mean) * ($1 - mean) } / Double(values.count)
        return sqrt(variance) / mean
    }

    private func weightedEntropy() -> Double {
        guard destinationFlows > 0 else { return 0 }
        let n = Double(destinationFlows)
        return -destinations.values.reduce(0) { total, count in
            let p = Double(count) / n
            return total + p * log2(p)
        }
    }
}

final class ReferenceFlowDNAStore: @unchecked Sendable {
    static let defaultMinBaselineFlows = 30
    static let defaultDriftThreshold = 2
    static let defaultMaxProcesses = 2000
    static let defaultAlertCooldown: TimeInterval = 7200
    static let componentCount = 4
    static let rhythmTrustFloor = 0.1

    private let lock = NSLock()
    private var baselines: [String: FlowDNA] = [:]
    private var baselineWindows: [String: ReferenceFlowMetabolism] = [:]
    private var liveWindows: [String: ReferenceFlowMetabolism] = [:]
    private var lastAlert: [String: Date] = [:]
    private var dismissed: Set<String> = []
    private var cursors: [String: ProcessCursor] = [:]
    private var displayNames: [String: String] = [:]

    private let minBaselineFlows: Int
    private let driftThreshold: Int
    private let maxProcesses: Int
    private let alertCooldown: TimeInterval

    struct ConnectionCursor { var flows: Int; var bytesOut: Int64; var bytesIn: Int64; var lastSeen: Date }
    struct ProcessCursor { var connections: [String: ConnectionCursor]; var flows: Int }

    init(minBaselineFlows: Int = ReferenceFlowDNAStore.defaultMinBaselineFlows,
                driftThreshold: Int = ReferenceFlowDNAStore.defaultDriftThreshold,
                maxProcesses: Int = ReferenceFlowDNAStore.defaultMaxProcesses,
                alertCooldown: TimeInterval = ReferenceFlowDNAStore.defaultAlertCooldown) {
        self.minBaselineFlows = minBaselineFlows
        self.driftThreshold = driftThreshold
        self.maxProcesses = maxProcesses
        self.alertCooldown = alertCooldown
    }


    static func drift(baseline: FlowDNA, live: FlowDNA, process: String = "", at now: Date = Date()) -> DriftResult {
        var reasons: [String] = []

        if baseline.meanFlowBytes > 0 {
            let ratio = live.meanFlowBytes / baseline.meanFlowBytes
            if ratio > 4 || ratio < 0.25 {
                reasons.append("mean burst size shifted \(String(format: "%.1f", ratio))x "
                    + "(\(String(format: "%.0f", baseline.meanFlowBytes))B → \(String(format: "%.0f", live.meanFlowBytes))B)")
            }
        }
        if baseline.rhythmCV > rhythmTrustFloor {
            let r = live.rhythmCV / baseline.rhythmCV
            if r > 3 || r < 0.33 {
                reasons.append("rhythm changed \(String(format: "%.1f", r))x "
                    + "(cv \(String(format: "%.2f", baseline.rhythmCV)) → \(String(format: "%.2f", live.rhythmCV)))")
            }
        }
        if abs(live.logOutInRatio - baseline.logOutInRatio) > 1.0 {
            reasons.append("out:in ratio inverted (\(String(format: "%.2f", baseline.outInRatio)) → \(String(format: "%.2f", live.outInRatio)))")
        }
        let de = baseline.destEntropy - live.destEntropy
        if de > 2.0 && baseline.destEntropy > 2 {
            reasons.append("destinations funneled (entropy \(String(format: "%.1f", baseline.destEntropy)) → \(String(format: "%.1f", live.destEntropy)) bits)")
        }

        return DriftResult(process: process, score: Double(reasons.count) / Double(componentCount),
                           reasons: reasons, baseline: baseline, live: live, firedAt: now)
    }


    @discardableResult
    func observe(_ connections: [Connection], now: Date) -> [DriftResult] {
        var fired: [DriftResult] = []
        lock.withLock {
            var byProcess: [String: [Connection]] = [:]
            for c in connections {
                let key = Self.key(c.app.name)
                if baselines[key] == nil && cursors[key] == nil && cursors.count >= maxProcesses { continue }
                byProcess[key, default: []].append(c)
            }
            for key in byProcess.keys.sorted() {
                if let result = observeProcess(key, connections: byProcess[key] ?? [], now: now) { fired.append(result) }
            }
        }
        return fired
    }

    private func observeProcess(_ key: String, connections: [Connection], now: Date) -> DriftResult? {
        let deltas = deltas(for: key, connections: connections)
        guard !deltas.isEmpty else { return nil }
        guard let name = displayNames[key] else { return nil }

        var baselineWindow = baselineWindows[key] ?? ReferenceFlowMetabolism()
        for d in deltas { d.add(to: &baselineWindow, now: now) }
        baselineWindows[key] = baselineWindow

        if baselines[key] == nil {
            if baselineWindow.flows >= minBaselineFlows {
                baselines[key] = baselineWindow.profile()
                liveWindows.removeValue(forKey: key)
            }
            return nil
        }

        var live = liveWindows[key] ?? ReferenceFlowMetabolism()
        for d in deltas { d.add(to: &live, now: now) }

        if live.flows < minBaselineFlows || dismissed.contains(key) {
            liveWindows[key] = live
            return nil
        }

        let profile = live.profile()
        liveWindows[key] = ReferenceFlowMetabolism()

        let baseline = baselines[key]!
        let result = Self.drift(baseline: baseline, live: profile, process: name, at: now)
        guard result.driftedFeatureCount >= driftThreshold else { return nil }
        if let last = lastAlert[key], now.timeIntervalSince(last) < alertCooldown { return nil }
        lastAlert[key] = now
        return result
    }

    private func deltas(for key: String, connections: [Connection]) -> [FlowDelta] {
        var cursor = cursors[key] ?? ProcessCursor(connections: [:], flows: 0)
        if let first = connections.first?.app.name, displayNames[key] == nil { displayNames[key] = first }

        var out: [FlowDelta] = []
        var total = 0
        for c in connections {
            let sent = Int64(truncatingIfNeeded: c.bytesSent)
            let received = Int64(truncatingIfNeeded: c.bytesReceived)
            let previous = cursor.connections[c.id]
            var flows = c.connectionCount - (previous?.flows ?? 0)
            var bytesOut = sent - (previous?.bytesOut ?? 0)
            var bytesIn = received - (previous?.bytesIn ?? 0)
            if flows < 0 || bytesOut < 0 || bytesIn < 0 {
                flows = 0; bytesOut = 0; bytesIn = 0
            }
            cursor.connections[c.id] = ConnectionCursor(flows: c.connectionCount, bytesOut: sent,
                                                        bytesIn: received, lastSeen: c.lastSeen)
            guard flows > 0 || bytesOut > 0 || bytesIn > 0 else { continue }
            total += flows
            out.append(FlowDelta(flows: flows, bytesOut: bytesOut, bytesIn: bytesIn,
                                 destination: c.endpoint.displayHost, firstSeen: c.firstSeen,
                                 lastSeen: c.lastSeen, previousLastSeen: previous?.lastSeen))
        }
        cursor.flows += total
        cursors[key] = cursor
        return out
    }

    struct FlowDelta {
        var flows: Int
        var bytesOut: Int64
        var bytesIn: Int64
        var destination: String
        var firstSeen: Date
        var lastSeen: Date
        var previousLastSeen: Date?

        func add(to metabolism: inout ReferenceFlowMetabolism, now: Date) {
            metabolism.addWindow(flows: flows, bytesOut: bytesOut, bytesIn: bytesIn,
                                 destination: destination, firstSeen: firstSeen,
                                 lastSeen: lastSeen, previousLastSeen: previousLastSeen)
        }
    }

    var cursorCount: Int { lock.withLock { cursors.values.reduce(0) { $0 + $1.connections.count } } }

    func forgetConnections(before date: Date, historyCount count: Int, isInHistory: (String) -> Bool) {
        lock.withLock {
            guard cursors.values.reduce(0, { $0 + $1.connections.count }) > count else { return }
            cursors = cursors.mapValues { cursor in
                ProcessCursor(connections: cursor.connections.filter { $0.value.lastSeen.isAtLeast(date) || isInHistory($0.key) }, flows: cursor.flows)
            }
        }
    }


    func rebaseline(process: String) -> Bool {
        lock.withLock {
            let key = Self.key(process)
            guard let window = baselineWindows[key] else { return false }
            baselines[key] = window.profile()
            liveWindows.removeValue(forKey: key)
            dismissed.remove(key)
            return true
        }
    }

    func dismiss(process: String) {
        _ = lock.withLock { dismissed.insert(Self.key(process)) }
    }

    func isDismissed(process: String) -> Bool {
        lock.withLock { dismissed.contains(Self.key(process)) }
    }

    func reset(process: String) {
        let key = Self.key(process)
        lock.withLock {
            baselines.removeValue(forKey: key)
            baselineWindows.removeValue(forKey: key)
            liveWindows.removeValue(forKey: key)
            lastAlert.removeValue(forKey: key)
            cursors.removeValue(forKey: key)
            dismissed.remove(key)
        }
    }

    func resetAll() {
        lock.withLock {
            baselines.removeAll(); baselineWindows.removeAll(); liveWindows.removeAll()
            lastAlert.removeAll(); cursors.removeAll(); dismissed.removeAll()
        }
    }

    func baseline(for process: String) -> FlowDNA? {
        lock.withLock { baselines[Self.key(process)] }
    }

    struct Status: Sendable, Hashable {
        let baselined: Int
        let learning: Int
        let tracking: Int
    }

    var status: Status {
        lock.withLock {
            Status(baselined: baselines.count,
                   learning: baselineWindows.count - baselines.count,
                   tracking: liveWindows.count)
        }
    }

    static func key(_ processName: String) -> String { processName.lowercased() }
}

private extension Date {
    func isAtMost(_ other: Date) -> Bool { timeIntervalSinceReferenceDate <= other.timeIntervalSinceReferenceDate }
    func isAtLeast(_ other: Date) -> Bool { timeIntervalSinceReferenceDate >= other.timeIntervalSinceReferenceDate }
}
