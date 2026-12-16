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

    public var detectsInForce: Bool { identifies && detects }
    public var blocksMismatchInForce: Bool { identifies && blocksMismatch }
    public var readsTlsPostureInForce: Bool { identifies && readsTlsPosture }
    public var blocksWeakTlsInForce: Bool { identifies && blocksWeakTls }
    public var keepsEvidenceInForce: Bool { detectsInForce && keepsEvidence }
    public var preventsInForce: Bool { detectsInForce && prevents && !dropSIDs.isEmpty }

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

    public var title: String { "\(message.isEmpty ? "Rule" : message) (sid \(sid))" }
}

public struct InspectionReport: Sendable, Codable, Hashable {
    public static let maximumHits = 8

    public var connectionID: String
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

    public static func dropReason(_ hit: InspectionHit) -> String { "\(idsDropPrefix): \(hit.title)" }

    public static func patternDropReason(_ object: String) -> String { "\(patternDropPrefix) \(object)" }

    public static func mismatchDropReason(_ why: String) -> String { "\(mismatchDropPrefix): \(why)" }

    public static func weakTlsDropReason(_ what: String) -> String { "\(weakTlsDropPrefix): \(what)" }
}

public struct InspectionEngine: Sendable {
    public static let maximumMessage = 200

    public let settings: InspectionSettings
    let rules: [PacketRule]
    let caseless: Bool
    public let skipped: Int

    public init(_ settings: InspectionSettings = InspectionSettings()) {
        self.settings = settings.bounded()
        let set = self.settings.detectsInForce ? PacketRuleSet(text: self.settings.rules.joined(separator: "\n")) : nil
        let loaded = set?.rules ?? []
        let usable = loaded.filter { $0.transport == "tcp" || $0.transport == "udp" || $0.transport == "ip" }
        rules = usable.filter { $0.action == "pass" } + usable.filter { $0.action != "pass" }
        caseless = rules.contains(where: \.isCaseless)
        skipped = set?.skipped.count ?? 0
    }

    public var identifies: Bool { settings.identifies }
    public var ruleCount: Int { rules.count }

    public func scan(_ payload: [UInt8], transport: String, source: (ip: String, port: UInt16),
                     destination: (ip: String, port: UInt16), outbound: Bool,
                     direction: PacketRule.FlowDirection? = nil) -> [InspectionHit] {
        guard settings.detectsInForce, !rules.isEmpty else { return [] }
        let subject = PacketRule.Subject(transport: transport, srcIP: source.ip, dstIP: destination.ip, srcPort: source.port,
                                         dstPort: destination.port, payload: payload, flowDirection: direction,
                                         caseless: caseless, prefilter: rules.count >= PacketRule.prefilterFrom)
        var hits: [InspectionHit] = []
        for rule in rules where rule.matches(subject) {
            if rule.action == "pass" { return [] }
            guard !hits.contains(where: { $0.sid == rule.sid }) else { continue }
            hits.append(InspectionHit(sid: rule.sid, message: String(rule.message.prefix(Self.maximumMessage)),
                                      priority: rule.priority, outbound: outbound,
                                      drops: settings.dropSIDs.contains(rule.sid)))
            if hits.count >= InspectionReport.maximumHits { break }
        }
        return hits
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

    private struct Side {
        var bytes: [UInt8] = []
        var peeks = 0
        var done = false
    }

    public static let maximumNamePeeks = 4

    public let endpoints: Endpoints
    private let outboundLimit: Int
    private let exemptsUnrecognised: Bool
    private let exemptsPrevention: Bool
    private let bytePatterns: [BytePatternObject]
    private var outbound = Side(), inbound = Side()
    public private(set) var identified: IdentifiedProtocol?
    public private(set) var mismatch: String?
    public private(set) var hits: [InspectionHit] = []
    public private(set) var dropped: InspectionHit?
    public private(set) var droppedForMismatch = false
    public private(set) var droppedByPattern: String?
    public private(set) var weakTls: String?
    public private(set) var droppedForWeakTls = false
    public private(set) var tls: TlsPosture?
    public private(set) var evidenceSent: [UInt8] = []
    public private(set) var evidenceReceived: [UInt8] = []
    public private(set) var revision = 0

    public init(_ endpoints: Endpoints, outboundLimit: Int = ProtocolIdentifier.maximumBytes, exemptsUnrecognised: Bool = false,
                bytePatterns: [BytePatternObject] = [], exemptsPrevention: Bool = false) {
        self.bytePatterns = bytePatterns
        self.exemptsPrevention = exemptsPrevention
        self.exemptsUnrecognised = exemptsUnrecognised
        self.endpoints = endpoints
        self.outboundLimit = min(max(outboundLimit, ProtocolIdentifier.maximumBytes), 5 + ProtocolIdentifier.maximumRecord)
    }

    public var isFinished: Bool { outbound.done && inbound.done }

    public mutating func consume(_ chunk: [UInt8], at offset: Int, outbound isOutbound: Bool, engine: InspectionEngine,
                                 mayDrop: Bool = true) -> Step {
        var side = isOutbound ? outbound : inbound
        defer { if isOutbound { outbound = side } else { inbound = side } }
        guard !side.done else { return .pass }
        let limit = isOutbound ? outboundLimit : ProtocolIdentifier.maximumBytes
        if offset >= 0, offset <= side.bytes.count, offset < limit {
            side.bytes.removeSubrange(offset...)
            side.bytes.append(contentsOf: chunk.prefix(limit - offset))
        }
        let result = ProtocolIdentifier.identify(side.bytes, outbound: isOutbound, datagram: endpoints.datagram, limit: limit,
                                                  incoming: endpoints.incoming)
        let allowedPeeks = isOutbound && outboundLimit > ProtocolIdentifier.maximumBytes ? Self.maximumNamePeeks : 1
        if case .needsBytes(let needed) = result, !endpoints.datagram, side.peeks < allowedPeeks, needed > side.bytes.count, needed <= limit {
            side.peeks += 1
            return .peek(needed)
        }
        side.done = true
        let bytes = side.bytes
        side.bytes = []
        if isOutbound, tls == nil, !endpoints.datagram, engine.settings.readsTlsPostureInForce, let posture = TlsPosture.of(bytes) {
            tls = posture
            revision += 1
        }
        if engine.settings.keepsEvidenceInForce {
            let kept = Array(bytes.prefix(FindingEvidence.maximumBytes))
            if isOutbound { evidenceSent = kept } else { evidenceReceived = kept }
            if hits.contains(where: { $0.severity == .critical }), !kept.isEmpty { revision += 1 }
        }
        let found: IdentifiedProtocol
        switch result {
        case .identified(let p): found = p
        case .needsBytes: found = IdentifiedProtocol(kind: .tls)
        }
        return finish(bytes, found: found, outbound: isOutbound, engine: engine, mayDrop: mayDrop)
    }

    private mutating func finish(_ bytes: [UInt8], found: IdentifiedProtocol, outbound isOutbound: Bool, engine: InspectionEngine,
                                 mayDrop: Bool) -> Step {
        if identified == nil || (identified?.kind == .unknown && found.kind != .unknown) {
            identified = found
            revision += 1
        }
        if mismatch == nil, !bytes.isEmpty, let current = identified, current.kind != .unknown || isOutbound,
           let reason = ProtocolIdentifier.mismatch(current, port: endpoints.servicePort, datagram: endpoints.datagram) {
            mismatch = reason
            revision += 1
            if mayDrop, engine.settings.blocksMismatchInForce, !(exemptsUnrecognised && current.kind == .unknown) {
                droppedForMismatch = true
                revision += 1
                return .dropMismatch(reason)
            }
        }
        if let what = weakNegotiation(in: bytes, outbound: isOutbound) {
            weakTls = what
            revision += 1
            if mayDrop, engine.settings.blocksWeakTlsInForce {
                droppedForWeakTls = true
                revision += 1
                return .dropWeakTls(what)
            }
        }
        if mayDrop, engine.settings.identifies, droppedByPattern == nil,
           let object = bytePatterns.first(where: { $0.matches(bytes, outbound: isOutbound) }) {
            droppedByPattern = object.name
            revision += 1
            return .dropPattern(object.name)
        }
        let local = (ip: endpoints.localIP, port: endpoints.localPort), remote = (ip: endpoints.remoteIP, port: endpoints.remotePort)
        let found = engine.scan(Array(bytes.prefix(ProtocolIdentifier.maximumBytes)), transport: endpoints.datagram ? "udp" : "tcp",
                                source: isOutbound ? local : remote, destination: isOutbound ? remote : local, outbound: isOutbound,
                                direction: Self.direction(outbound: isOutbound, incoming: endpoints.incoming))
        for hit in found where hits.count < InspectionReport.maximumHits && !hits.contains(where: { $0.sid == hit.sid }) {
            hits.append(hit)
            revision += 1
        }
        if mayDrop, !exemptsPrevention, engine.settings.preventsInForce, let drop = found.first(where: \.drops) {
            dropped = drop
            revision += 1
            return .drop(drop)
        }
        return .pass
    }

    private func weakNegotiation(in bytes: [UInt8], outbound isOutbound: Bool) -> String? {
        guard weakTls == nil, !isOutbound, !endpoints.incoming, !endpoints.datagram else { return nil }
        return TlsServerHello.parse(bytes)?.weakness
    }

    public static func direction(outbound: Bool, incoming: Bool) -> PacketRule.FlowDirection {
        outbound != incoming ? .toServer : .toClient
    }

    public func report(connectionID: String, host: String, at: Date = Date()) -> InspectionReport {
        let critical = hits.contains { $0.severity == .critical }
        return InspectionReport(connectionID: connectionID, host: host, port: endpoints.servicePort, identified: identified,
                                mismatch: mismatch, hits: hits, dropped: dropped, droppedForMismatch: droppedForMismatch, droppedByPattern: droppedByPattern, at: at,
                                evidenceSent: critical && !evidenceSent.isEmpty ? Data(evidenceSent) : nil,
                                evidenceReceived: critical && !evidenceReceived.isEmpty ? Data(evidenceReceived) : nil, tls: tls,
                                weakTls: weakTls, droppedForWeakTls: droppedForWeakTls)
    }
}
