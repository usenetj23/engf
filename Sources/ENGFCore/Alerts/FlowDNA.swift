import Foundation


public struct FlowDNA: Sendable, Codable, Hashable {
    public var meanFlowBytes: Double
    public var rhythmCV: Double
    public var outInRatio: Double
    public var logOutInRatio: Double
    public var destEntropy: Double
    public var flows: Int
    public var bytesOut: Int64
    public var bytesIn: Int64

    public init(meanFlowBytes: Double, rhythmCV: Double, outInRatio: Double, logOutInRatio: Double,
                destEntropy: Double, flows: Int, bytesOut: Int64 = 0, bytesIn: Int64 = 0) {
        self.meanFlowBytes = meanFlowBytes; self.rhythmCV = rhythmCV; self.outInRatio = outInRatio
        self.logOutInRatio = logOutInRatio; self.destEntropy = destEntropy; self.flows = flows
        self.bytesOut = bytesOut; self.bytesIn = bytesIn
    }

    public static func profile(for connections: [Connection]) -> FlowDNA {
        var metabolism = FlowMetabolism()
        for c in connections {
            metabolism.addWindow(flows: c.connectionCount,
                                 bytesOut: Int64(truncatingIfNeeded: c.bytesSent),
                                 bytesIn: Int64(truncatingIfNeeded: c.bytesReceived),
                                 destination: c.endpoint.displayHost,
                                 firstSeen: c.firstSeen, lastSeen: c.lastSeen, previousLastSeen: nil)
        }
        return metabolism.profile()
    }
}

public struct DriftResult: Sendable, Codable, Hashable {
    public let process: String
    public let score: Double
    public let reasons: [String]
    public let baseline: FlowDNA
    public let live: FlowDNA
    public let firedAt: Date

    public init(process: String, score: Double, reasons: [String], baseline: FlowDNA, live: FlowDNA, firedAt: Date) {
        self.process = process; self.score = score; self.reasons = reasons
        self.baseline = baseline; self.live = live; self.firedAt = firedAt
    }

    public var driftedFeatureCount: Int { reasons.count }

    public var suggestedSeverity: AlertSeverity { .warning }

    public var message: String {
        "\(process) changed its network metabolism: \(reasons.joined(separator: "; ")). "
        + "The binary is the same but the behavior is not. Legit update or compromise? "
        + "Re-baseline to dismiss."
    }

    public func alert(kind: SecurityAlertKind) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: suggestedSeverity, message: message,
                      entity: "proc:\(process.lowercased())", appNames: [process], occurredAt: firedAt)
    }
}


struct FlowMetabolism {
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


public final class FlowDNAStore: @unchecked Sendable {
    public static let defaultMinBaselineFlows = 30
    public static let defaultDriftThreshold = 2
    public static let defaultMaxProcesses = 2000
    public static let defaultAlertCooldown: TimeInterval = 7200
    public static let componentCount = 4
    public static let rhythmTrustFloor = 0.1

    private let lock = NSLock()
    private var baselines: [String: FlowDNA] = [:]
    private var baselineWindows: [String: FlowMetabolism] = [:]
    private var liveWindows: [String: FlowMetabolism] = [:]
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

    public init(minBaselineFlows: Int = FlowDNAStore.defaultMinBaselineFlows,
                driftThreshold: Int = FlowDNAStore.defaultDriftThreshold,
                maxProcesses: Int = FlowDNAStore.defaultMaxProcesses,
                alertCooldown: TimeInterval = FlowDNAStore.defaultAlertCooldown) {
        self.minBaselineFlows = minBaselineFlows
        self.driftThreshold = driftThreshold
        self.maxProcesses = maxProcesses
        self.alertCooldown = alertCooldown
    }


    public static func drift(baseline: FlowDNA, live: FlowDNA, process: String = "", at now: Date = Date()) -> DriftResult {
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
    public func observe(_ connections: [Connection], now: Date) -> [DriftResult] {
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

        var baselineWindow = baselineWindows[key] ?? FlowMetabolism()
        for d in deltas { d.add(to: &baselineWindow, now: now) }
        baselineWindows[key] = baselineWindow

        if baselines[key] == nil {
            if baselineWindow.flows >= minBaselineFlows {
                baselines[key] = baselineWindow.profile()
                liveWindows.removeValue(forKey: key)
            }
            return nil
        }

        var live = liveWindows[key] ?? FlowMetabolism()
        for d in deltas { d.add(to: &live, now: now) }

        if live.flows < minBaselineFlows || dismissed.contains(key) {
            liveWindows[key] = live
            return nil
        }

        let profile = live.profile()
        liveWindows[key] = FlowMetabolism()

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

        func add(to metabolism: inout FlowMetabolism, now: Date) {
            metabolism.addWindow(flows: flows, bytesOut: bytesOut, bytesIn: bytesIn,
                                 destination: destination, firstSeen: firstSeen,
                                 lastSeen: lastSeen, previousLastSeen: previousLastSeen)
        }
    }


    public func rebaseline(process: String) -> Bool {
        lock.withLock {
            let key = Self.key(process)
            guard let window = baselineWindows[key] else { return false }
            baselines[key] = window.profile()
            liveWindows.removeValue(forKey: key)
            dismissed.remove(key)
            return true
        }
    }

    public func dismiss(process: String) {
        _ = lock.withLock { dismissed.insert(Self.key(process)) }
    }

    public func isDismissed(process: String) -> Bool {
        lock.withLock { dismissed.contains(Self.key(process)) }
    }

    public func reset(process: String) {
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

    public func resetAll() {
        lock.withLock {
            baselines.removeAll(); baselineWindows.removeAll(); liveWindows.removeAll()
            lastAlert.removeAll(); cursors.removeAll(); dismissed.removeAll()
        }
    }

    public func baseline(for process: String) -> FlowDNA? {
        lock.withLock { baselines[Self.key(process)] }
    }

    public struct Status: Sendable, Hashable {
        public let baselined: Int
        public let learning: Int
        public let tracking: Int
    }

    public var status: Status {
        lock.withLock {
            Status(baselined: baselines.count,
                   learning: baselineWindows.count - baselines.count,
                   tracking: liveWindows.count)
        }
    }

    static func key(_ processName: String) -> String { processName.lowercased() }
}
