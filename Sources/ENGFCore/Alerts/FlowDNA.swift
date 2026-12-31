import ENGFRust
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
        FlowSnapshot(connections).withPointers { FlowDNA(engf_detect_dna_profile($0, $1, $2, $3)) }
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
        [
            stored("\(process) changed its network metabolism: \(reasons.joined(separator: "; "))."),
            stored("The binary is the same but the behavior is not."),
            stored("Legit update or compromise? Re-baseline to dismiss."),
        ].joined(separator: " ")
    }

    public func alert(kind: SecurityAlertKind) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: suggestedSeverity, message: message,
                      entity: "proc:\(process.lowercased())", appNames: [process], occurredAt: firedAt)
    }
}

extension FlowDNA {
    init(_ p: EngfDetectProfile) {
        self.init(meanFlowBytes: p.mean_bytes, rhythmCV: p.rhythm, outInRatio: p.out_in, logOutInRatio: p.log_out_in,
                  destEntropy: p.entropy, flows: Int(p.flows), bytesOut: p.bytes_out, bytesIn: p.bytes_in)
    }

    fileprivate var inLibrary: EngfDetectProfile {
        EngfDetectProfile(mean_bytes: meanFlowBytes, rhythm: rhythmCV, out_in: outInRatio, log_out_in: logOutInRatio,
                          entropy: destEntropy, flows: Int64(flows), bytes_out: bytesOut, bytes_in: bytesIn)
    }
}

private struct FlowSnapshot {
    private var seen: [EngfDetectSeen] = []
    private var texts: [UInt8] = []

    init(_ connections: [Connection]) {
        seen.reserveCapacity(connections.count)
        var keys: [String: String] = [:]
        for c in connections {
            let key = keys[c.app.name] ?? FlowDNAStore.key(c.app.name)
            keys[c.app.name] = key
            let program = add(key), name = add(c.app.name), id = add(c.id.canonical), destination = add(c.endpoint.displayHost.canonical)
            seen.append(EngfDetectSeen(flows: Int64(c.connectionCount), sent: Int64(truncatingIfNeeded: c.bytesSent),
                                       received: Int64(truncatingIfNeeded: c.bytesReceived),
                                       first: c.firstSeen.timeIntervalSinceReferenceDate, last: c.lastSeen.timeIntervalSinceReferenceDate,
                                       program: program, name: name, id: id, destination: destination))
        }
    }

    private mutating func add(_ text: String) -> UInt32 {
        let start = texts.count
        texts.append(contentsOf: text.utf8)
        return UInt32(clamping: texts.count - start)
    }

    func withPointers<R>(_ body: (UnsafePointer<EngfDetectSeen>?, Int, UnsafePointer<UInt8>?, Int) -> R) -> R {
        seen.withUnsafeBufferPointer { seen in texts.withUnsafeBufferPointer { body(seen.baseAddress, seen.count, $0.baseAddress, $0.count) } }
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
    private let habits: OpaquePointer

    public init(minBaselineFlows: Int = FlowDNAStore.defaultMinBaselineFlows,
                driftThreshold: Int = FlowDNAStore.defaultDriftThreshold,
                maxProcesses: Int = FlowDNAStore.defaultMaxProcesses,
                alertCooldown: TimeInterval = FlowDNAStore.defaultAlertCooldown) {
        habits = engf_detect_dna_new(EngfDetectDnaLimits(flows: Int64(minBaselineFlows), changes: Int64(driftThreshold), programs: Int64(maxProcesses),
                                                         cooldown: alertCooldown, rhythm_floor: Self.rhythmTrustFloor))
    }

    deinit { engf_detect_dna_free(habits) }


    public static func drift(baseline: FlowDNA, live: FlowDNA, process: String = "", at now: Date = Date()) -> DriftResult {
        result(engf_detect_dna_drift(baseline.inLibrary, live.inLibrary, rhythmTrustFloor), baseline: baseline, live: live, process: process, at: now)
    }

    private static func result(_ drift: EngfDetectDrift, baseline: FlowDNA, live: FlowDNA, process: String, at now: Date) -> DriftResult {
        func number(_ value: Double, _ digits: Int) -> String { String(format: "%.\(digits)f", value) }
        var reasons: [String] = []
        if drift.changed & 1 != 0 {
            reasons.append(stored("mean burst size shifted \(number(drift.size_factor, 1))x (\(number(baseline.meanFlowBytes, 0))B → \(number(live.meanFlowBytes, 0))B)"))
        }
        if drift.changed & 2 != 0 {
            reasons.append(stored("rhythm changed \(number(drift.rhythm_factor, 1))x (cv \(number(baseline.rhythmCV, 2)) → \(number(live.rhythmCV, 2)))"))
        }
        if drift.changed & 4 != 0 {
            reasons.append(stored("out:in ratio inverted (\(number(baseline.outInRatio, 2)) → \(number(live.outInRatio, 2)))"))
        }
        if drift.changed & 8 != 0 {
            reasons.append(stored("destinations funneled (entropy \(number(baseline.destEntropy, 1)) → \(number(live.destEntropy, 1)) bits)"))
        }
        return DriftResult(process: process, score: Double(reasons.count) / Double(componentCount),
                           reasons: reasons, baseline: baseline, live: live, firedAt: now)
    }


    @discardableResult
    public func observe(_ connections: [Connection], now: Date) -> [DriftResult] {
        let snapshot = FlowSnapshot(connections)
        return lock.withLock {
            let count = snapshot.withPointers { engf_detect_dna_observe(habits, $0, $1, $2, $3, now.timeIntervalSinceReferenceDate) }
            assert(count >= 0, "The library did not take the connections")
            return (0 ..< max(0, count)).map { index in
                var found = EngfDetectDnaFound()
                let process = String(copying: 64) { engf_detect_dna_found(habits, index, &found, $0.baseAddress, $0.count) }
                return Self.result(found.drift, baseline: FlowDNA(found.baseline), live: FlowDNA(found.live), process: process, at: now)
            }
        }
    }

    public var cursorCount: Int { lock.withLock { engf_detect_dna_cursors(habits) } }

    public func forgetConnections(before date: Date, historyCount count: Int, isInHistory: (String) -> Bool) {
        withoutActuallyEscaping(isInHistory) { isInHistory in
            withUnsafePointer(to: isInHistory) { context in
                lock.withLock {
                    engf_detect_dna_forget_connections(habits, date.timeIntervalSinceReferenceDate, Int64(count), UnsafeMutableRawPointer(mutating: context)) {
                        guard let ask = $0?.assumingMemoryBound(to: ((String) -> Bool).self) else { return true }
                        return ask.pointee(String(decoding: UnsafeBufferPointer(start: $1, count: $2), as: UTF8.self))
                    }
                }
            }
        }
    }


    public func rebaseline(process: String) -> Bool { withKey(of: process) { engf_detect_dna_rebaseline(habits, $0, $1) } }

    public func dismiss(process: String) { withKey(of: process) { engf_detect_dna_dismiss(habits, $0, $1) } }

    public func isDismissed(process: String) -> Bool { withKey(of: process) { engf_detect_dna_is_dismissed(habits, $0, $1) } }

    public func reset(process: String) { withKey(of: process) { engf_detect_dna_reset(habits, $0, $1) } }

    public func resetAll() { lock.withLock { engf_detect_dna_reset_all(habits) } }

    public func baseline(for process: String) -> FlowDNA? {
        var profile = EngfDetectProfile()
        return withKey(of: process) { engf_detect_dna_baseline(habits, $0, $1, &profile) } ? FlowDNA(profile) : nil
    }

    private func withKey<R>(of process: String, _ body: (UnsafePointer<UInt8>?, Int) -> R) -> R {
        Self.key(process).withCanonicalUTF8 { key in lock.withLock { body(key.baseAddress, key.count) } }
    }

    public struct Status: Sendable, Hashable {
        public let baselined: Int
        public let learning: Int
        public let tracking: Int
    }

    public var status: Status {
        let s = lock.withLock { engf_detect_dna_status(habits) }
        return Status(baselined: s.baselined, learning: s.learning, tracking: s.tracking)
    }

    static func key(_ processName: String) -> String { processName.lowercased().canonical }
}
