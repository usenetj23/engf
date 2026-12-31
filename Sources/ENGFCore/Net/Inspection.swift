import ENGFRust
import Foundation

public struct InspectionSettings: Sendable, Codable, Hashable {
    public static let maximumRules = 2000
    public static let maximumRuleLength = 4096
    public static let maximumRuleBytes = 512 * 1024
    public static let maximumDropRules = 2000
    public static let maximumExemptApps = 500

    public var identifies: Bool
    public var detects: Bool
    public var prevents: Bool
    public var rules: [String]
    public var dropSIDs: Set<Int>
    public var blocksMismatch: Bool
    public var keepsEvidence: Bool
    public var readsTlsPosture: Bool
    public var blocksWeakTls: Bool
    public var exemptApps: [AppRef]

    public init(identifies: Bool = false, detects: Bool = false, prevents: Bool = false, rules: [String] = [],
                dropSIDs: Set<Int> = [], blocksMismatch: Bool = false, keepsEvidence: Bool = false, readsTlsPosture: Bool = false,
                exemptApps: [AppRef] = [], blocksWeakTls: Bool = false) {
        self.readsTlsPosture = readsTlsPosture
        self.blocksWeakTls = blocksWeakTls
        self.exemptApps = exemptApps
        self.identifies = identifies; self.detects = detects; self.prevents = prevents
        self.rules = rules; self.dropSIDs = dropSIDs; self.blocksMismatch = blocksMismatch
        self.keepsEvidence = keepsEvidence
        self = bounded()
    }

    private enum Switch {
        static let identifies: UInt8 = 1, detects: UInt8 = 2, prevents: UInt8 = 4, blocksMismatch: UInt8 = 8, keepsEvidence: UInt8 = 16
        static let readsTlsPosture: UInt8 = 32, blocksWeakTls: UInt8 = 64
    }

    var switches: UInt8 {
        (identifies ? Switch.identifies : 0) | (detects ? Switch.detects : 0) | (prevents ? Switch.prevents : 0) | (blocksMismatch ? Switch.blocksMismatch : 0)
            | (keepsEvidence ? Switch.keepsEvidence : 0) | (readsTlsPosture ? Switch.readsTlsPosture : 0) | (blocksWeakTls ? Switch.blocksWeakTls : 0)
    }

    private func isInForce(_ which: UInt8) -> Bool { engf_inspection_in_force(switches, !dropSIDs.isEmpty) & which != 0 }

    public var detectsInForce: Bool { isInForce(Switch.detects) }
    public var blocksMismatchInForce: Bool { isInForce(Switch.blocksMismatch) }
    public var readsTlsPostureInForce: Bool { isInForce(Switch.readsTlsPosture) }
    public var blocksWeakTlsInForce: Bool { isInForce(Switch.blocksWeakTls) }
    public var keepsEvidenceInForce: Bool { isInForce(Switch.keepsEvidence) }
    public var preventsInForce: Bool { isInForce(Switch.prevents) }

    public func bounded() -> InspectionSettings {
        var copy = self
        var kept: [String] = [], bytes = 0
        for line in rules where kept.count < Self.maximumRules {
            let size = line.utf8.count
            guard size <= Self.maximumRuleLength, !line.contains(where: \.isNewline) else { continue }
            guard bytes + size <= Self.maximumRuleBytes else { break }
            kept.append(line); bytes += size
        }
        copy.rules = kept
        if dropSIDs.count > Self.maximumDropRules { copy.dropSIDs = Set(dropSIDs.sorted().prefix(Self.maximumDropRules)) }
        if exemptApps.count > Self.maximumExemptApps { copy.exemptApps = Array(exemptApps.prefix(Self.maximumExemptApps)) }
        return copy
    }

    public func exemptsFromPrevention(_ app: AppIdentity) -> Bool {
        exemptApps.contains { $0.matches(app) }
    }

    private enum CodingKeys: String, CodingKey {
        case identifies, detects, prevents, rules, dropSIDs, blocksMismatch, keepsEvidence, readsTlsPosture, exemptApps, blocksWeakTls
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(identifies: try c.decodeIfPresent(Bool.self, forKey: .identifies) ?? false,
                  detects: try c.decodeIfPresent(Bool.self, forKey: .detects) ?? false,
                  prevents: try c.decodeIfPresent(Bool.self, forKey: .prevents) ?? false,
                  rules: try Self.boundedRules(c),
                  dropSIDs: try Self.boundedDropSIDs(c),
                  blocksMismatch: try c.decodeIfPresent(Bool.self, forKey: .blocksMismatch) ?? false,
                  keepsEvidence: try c.decodeIfPresent(Bool.self, forKey: .keepsEvidence) ?? false,
                  readsTlsPosture: try c.decodeIfPresent(Bool.self, forKey: .readsTlsPosture) ?? false,
                  exemptApps: (try? c.decodeIfPresent([AppRef].self, forKey: .exemptApps)) ?? [],
                  blocksWeakTls: (try? c.decodeIfPresent(Bool.self, forKey: .blocksWeakTls)) ?? false)
    }

    private static func boundedRules(_ c: KeyedDecodingContainer<CodingKeys>) throws -> [String] {
        guard c.contains(.rules), var list = try? c.nestedUnkeyedContainer(forKey: .rules) else { return [] }
        var lines: [String] = [], bytes = 0
        while !list.isAtEnd, lines.count < maximumRules {
            guard let line = try? list.decode(String.self) else { _ = try? list.decode(DiscardedValue.self); continue }
            guard line.utf8.count <= maximumRuleLength else { continue }
            guard bytes + line.utf8.count <= maximumRuleBytes else { break }
            lines.append(line); bytes += line.utf8.count
        }
        return lines
    }

    private static func boundedDropSIDs(_ c: KeyedDecodingContainer<CodingKeys>) throws -> Set<Int> {
        guard c.contains(.dropSIDs), var list = try? c.nestedUnkeyedContainer(forKey: .dropSIDs) else { return [] }
        var sids = Set<Int>()
        while !list.isAtEnd, sids.count < maximumDropRules {
            if let sid = try? list.decode(Int.self) { sids.insert(sid) } else { _ = try? list.decode(DiscardedValue.self) }
        }
        return sids
    }

    private struct DiscardedValue: Decodable {
        init(from decoder: Decoder) throws {}
    }
}

public struct InspectionHit: Sendable, Codable, Hashable {
    public var sid: Int
    public var message: String
    public var priority: Int
    public var outbound: Bool
    public var drops: Bool

    public init(sid: Int, message: String, priority: Int, outbound: Bool, drops: Bool) {
        self.sid = sid; self.message = message; self.priority = priority; self.outbound = outbound; self.drops = drops
    }

    public var severity: AlertSeverity {
        switch priority {
        case ...1: .critical
        case 2: .warning
        default: .info
        }
    }

    public var title: String {
        let name = message.isEmpty ? stored("Rule") : message
        return stored("\(name) (sid \(String(sid)))")
    }
}

public struct InspectionReport: Sendable, Codable, Hashable {
    public static let maximumHits = 8

    public var connectionID: String
    public var flow: UUID?
    public var host: String
    public var port: UInt16
    public var identified: IdentifiedProtocol?
    public var mismatch: String?
    public var hits: [InspectionHit]
    public var dropped: InspectionHit?
    public var droppedForMismatch: Bool?
    public var droppedByPattern: String?
    public var at: Date
    public var evidenceSent: Data?
    public var evidenceReceived: Data?
    public var tls: TlsPosture?
    public var weakTls: String?
    public var droppedForWeakTls: Bool?

    public init(connectionID: String, host: String, port: UInt16, identified: IdentifiedProtocol? = nil, mismatch: String? = nil,
                hits: [InspectionHit] = [], dropped: InspectionHit? = nil, droppedForMismatch: Bool = false, droppedByPattern: String? = nil, at: Date = Date(),
                evidenceSent: Data? = nil, evidenceReceived: Data? = nil, tls: TlsPosture? = nil, weakTls: String? = nil,
                droppedForWeakTls: Bool = false) {
        self.tls = tls
        self.weakTls = weakTls
        self.droppedForWeakTls = droppedForWeakTls ? true : nil
        self.evidenceSent = evidenceSent.map { Data($0.prefix(FindingEvidence.maximumBytes)) }
        self.evidenceReceived = evidenceReceived.map { Data($0.prefix(FindingEvidence.maximumBytes)) }
        self.connectionID = connectionID; self.host = host; self.port = port; self.identified = identified
        self.mismatch = mismatch; self.hits = hits; self.dropped = dropped; self.at = at
        self.droppedForMismatch = droppedForMismatch ? true : nil
        self.droppedByPattern = droppedByPattern
    }

    static let idsDropPrefix = "Dropped by IPS"
    static let patternDropPrefix = "Byte pattern of"
    static let mismatchDropPrefix = "Protocol does not match the port"
    static let weakTlsDropPrefix = "Weak TLS negotiated"
    public static let dropReasonPrefixes = [idsDropPrefix, patternDropPrefix, mismatchDropPrefix, weakTlsDropPrefix]

    public static func dropReason(_ hit: InspectionHit) -> String { stored("Dropped by IPS: \(hit.title)") }

    public static func patternDropReason(_ object: String) -> String { stored("Byte pattern of \(object)") }

    public static func mismatchDropReason(_ why: String) -> String { stored("Protocol does not match the port: \(why)") }

    public static func weakTlsDropReason(_ what: String) -> String { stored("Weak TLS negotiated: \(what)") }
}

public struct InspectionEngine: Sendable {
    public static let maximumMessage = 200

    public let settings: InspectionSettings
    fileprivate let rules: PacketRuleSet?
    fileprivate let switches: UInt8
    fileprivate let drops: [Int64]
    public let ruleCount: Int
    public let skipped: Int

    public init(_ settings: InspectionSettings = InspectionSettings()) {
        self.settings = settings.bounded()
        switches = self.settings.switches
        drops = self.settings.dropSIDs.map(Int64.init).sorted()
        rules = self.settings.detectsInForce ? PacketRuleSet(text: self.settings.rules.joined(separator: "\n")) : nil
        ruleCount = rules?.rules.count { !$0.isICMP } ?? 0
        skipped = rules?.skipped.count ?? 0
    }

    public var identifies: Bool { settings.identifies }

    public func scan(_ payload: [UInt8], transport: String, source: (ip: String, port: UInt16),
                     destination: (ip: String, port: UInt16), outbound: Bool,
                     direction: PacketRule.FlowDirection? = nil, state: PacketRule.FlowState? = nil) -> [InspectionHit] {
        guard let rules, ruleCount > 0 else { return [] }
        let subject = PacketRule.Subject(transport: transport, srcIP: source.ip, dstIP: destination.ip, srcPort: source.port,
                                         dstPort: destination.port, payload: payload, flowDirection: direction, flowState: state)
        return rules.matching(subject, distinct: true, limit: InspectionReport.maximumHits).map { hit($0, outbound: outbound) }
    }

    private func hit(_ rule: PacketRule, outbound: Bool) -> InspectionHit {
        InspectionHit(sid: rule.sid, message: String(rule.message.prefix(Self.maximumMessage)), priority: rule.priority,
                      outbound: outbound, drops: settings.dropSIDs.contains(rule.sid))
    }

    fileprivate func hit(at place: UInt32, outbound: Bool) -> InspectionHit? {
        guard let rules, rules.rules.indices.contains(Int(place)) else { return nil }
        return hit(rules.rules[Int(place)], outbound: outbound)
    }
}

public struct FlowInspection: Sendable {
    public struct Endpoints: Sendable, Hashable {
        public var localIP: String, localPort: UInt16
        public var remoteIP: String, remotePort: UInt16
        public var datagram: Bool
        public var servicePort: UInt16
        public var incoming: Bool

        public init(localIP: String, localPort: UInt16, remoteIP: String, remotePort: UInt16, datagram: Bool, servicePort: UInt16,
                    incoming: Bool = false) {
            self.localIP = localIP; self.localPort = localPort; self.remoteIP = remoteIP; self.remotePort = remotePort
            self.datagram = datagram; self.servicePort = servicePort; self.incoming = incoming
        }
    }

    public enum Step: Sendable, Equatable {
        case peek(Int)
        case pass
        case drop(InspectionHit)
        case dropMismatch(String)
        case dropPattern(String)
        case dropWeakTls(String)
    }

    private final class Storage: @unchecked Sendable {
        let flow: OpaquePointer
        init(_ flow: OpaquePointer) { self.flow = flow }
        deinit { engf_inspection_free(flow) }

        func evidence(outbound: Bool) -> Data? {
            let count = engf_inspection_evidence(flow, outbound, nil, 0)
            guard count > 0 else { return nil }
            var bytes = [UInt8](repeating: 0, count: count)
            _ = engf_inspection_evidence(flow, outbound, &bytes, count)
            return Data(bytes)
        }
    }

    public let endpoints: Endpoints
    private var storage: Storage
    private let patternNames: [String]
    public private(set) var identified: IdentifiedProtocol?
    public private(set) var mismatch: String?
    public private(set) var hits: [InspectionHit] = []
    public private(set) var dropped: InspectionHit?
    public private(set) var droppedForMismatch = false
    public private(set) var droppedByPattern: String?
    public private(set) var weakTls: String?
    public private(set) var droppedForWeakTls = false
    public private(set) var tls: TlsPosture?
    public private(set) var revision = 0
    public private(set) var isFinished = false

    public init(_ endpoints: Endpoints, outboundLimit: Int = ProtocolIdentifier.maximumBytes, exemptsUnrecognised: Bool = false,
                bytePatterns: [BytePatternObject] = [], exemptsPrevention: Bool = false) {
        self.endpoints = endpoints
        patternNames = bytePatterns.map(\.name)
        var local = endpoints.localIP, remote = endpoints.remoteIP
        let flow = local.withUTF8 { local in
            remote.withUTF8 { remote in
                var ends = EngfInspectionEnds(local: local.baseAddress, local_length: local.count, remote: remote.baseAddress, remote_length: remote.count,
                                              local_port: endpoints.localPort, remote_port: endpoints.remotePort, service_port: endpoints.servicePort,
                                              is_datagram: endpoints.datagram, is_incoming: endpoints.incoming)
                return engf_inspection_new(&ends, max(0, outboundLimit), exemptsUnrecognised, exemptsPrevention)
            }
        }
        storage = Storage(flow)
        for object in bytePatterns { engf_inspection_add_patterns(flow, object.shared.handle) }
    }

    public mutating func consume(_ chunk: [UInt8], at offset: Int, outbound isOutbound: Bool, engine: InspectionEngine,
                                 mayDrop: Bool = true) -> Step {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(engf_inspection_copy(storage.flow)) }
        var out = EngfInspectionOutcome()
        withExtendedLifetime(engine) {
            engf_inspection_consume(storage.flow, chunk, chunk.count, Int64(offset), isOutbound, engine.switches, engine.rules?.library,
                                    engine.drops, engine.drops.count, mayDrop, &out)
        }
        note(out, outbound: isOutbound, engine: engine)
        switch out.step {
        case 1: return .peek(Int(out.value))
        case 2:
            guard let hit = engine.hit(at: out.value, outbound: isOutbound) else { return .pass }
            dropped = hit
            return .drop(hit)
        case 3:
            droppedForMismatch = true
            return .dropMismatch(mismatch ?? "")
        case 4:
            let name = patternNames[Int(out.value)]
            droppedByPattern = name
            return .dropPattern(name)
        case 5:
            droppedForWeakTls = true
            return .dropWeakTls(weakTls ?? "")
        default: return .pass
        }
    }

    private mutating func note(_ out: EngfInspectionOutcome, outbound: Bool, engine: InspectionEngine) {
        revision = Int(out.revision)
        isFinished = out.is_finished
        if out.has_protocol { identified = ProtocolIdentifier.described(out.protocol) }
        if out.has_mismatch {
            mismatch = ProtocolIdentifier.mismatchText(ProtocolIdentifier.kinds[Int(out.mismatched)], port: endpoints.servicePort, datagram: endpoints.datagram)
        }
        if out.has_weak_tls { weakTls = TlsServerHello(version: out.weak_version, cipherSuite: out.weak_suite).weakness }
        if out.has_posture { tls = TlsPosture(bits: out.posture) }
        guard out.hit_count > 0 else { return }
        withUnsafeBytes(of: out.hits) { places in
            hits += places.bindMemory(to: UInt32.self).prefix(Int(out.hit_count)).compactMap { engine.hit(at: $0, outbound: outbound) }
        }
    }

    public static func direction(outbound: Bool, incoming: Bool) -> PacketRule.FlowDirection {
        engf_inspection_direction(outbound, incoming) == 1 ? .toServer : .toClient
    }

    public static func state(datagram: Bool, otherSideSeen: Bool) -> PacketRule.FlowState {
        engf_inspection_state(datagram, otherSideSeen) == 1 ? .established : .notEstablished
    }

    public func report(connectionID: String, flow: UUID? = nil, host: String, at: Date = Date()) -> InspectionReport {
        var report = InspectionReport(connectionID: connectionID, host: host, port: endpoints.servicePort, identified: identified,
                         mismatch: mismatch, hits: hits, dropped: dropped, droppedForMismatch: droppedForMismatch, droppedByPattern: droppedByPattern, at: at,
                         evidenceSent: storage.evidence(outbound: true), evidenceReceived: storage.evidence(outbound: false), tls: tls,
                         weakTls: weakTls, droppedForWeakTls: droppedForWeakTls)
        report.flow = flow
        return report
    }
}
