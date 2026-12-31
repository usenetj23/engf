import ENGFRust
import Foundation

public struct PacketRule: Sendable {
    public enum FlowDirection: Sendable, Hashable {
        case toServer, toClient
    }

    public enum FlowState: Sendable, Hashable {
        case established, notEstablished
    }

    public let action: String
    public let message: String
    public let sid: Int
    public let priority: Int
    public let classtype: String
    public let ignoresFlow: Bool
    public var checksFlowPartlyInCaptures: Bool { ignoresFlow || flowDirection != nil || flowState != nil }
    let flowDirection: FlowDirection?
    let flowState: FlowState?
    let isICMP: Bool
    fileprivate let signatures: PacketSignatures
    fileprivate let index: Int

    public struct Subject: Sendable {
        private let transport: UInt8
        private let source: [UInt8], destination: [UInt8]
        private let srcPort: UInt16, dstPort: UInt16
        private let payload: [UInt8]
        private let icmpType: UInt8?, icmpCode: UInt8?
        private let flowDirection: FlowDirection?
        private let flowState: FlowState?
        fileprivate let prefilter: Bool

        public init(transport: String, srcIP: String, dstIP: String, srcPort: UInt16, dstPort: UInt16, payload: [UInt8],
                    icmpType: UInt8? = nil, icmpCode: UInt8? = nil, flowDirection: FlowDirection? = nil, flowState: FlowState? = nil,
                    prefilter: Bool = false) {
            let name = transport.lowercased()
            self.transport = name == "tcp" ? 1 : name == "udp" ? 2 : name.hasPrefix("icmp") ? 3 : 0
            source = IPAddress(srcIP)?.bytes ?? []; destination = IPAddress(dstIP)?.bytes ?? []
            self.srcPort = srcPort; self.dstPort = dstPort
            self.payload = payload
            self.icmpType = icmpType; self.icmpCode = icmpCode
            self.flowDirection = flowDirection
            self.flowState = flowState
            self.prefilter = prefilter
        }

        public init(_ packet: CapturePacket) {
            self.init(transport: packet.transport, srcIP: packet.srcIP, dstIP: packet.dstIP, srcPort: packet.srcPort,
                      dstPort: packet.dstPort, payload: packet.payload, icmpType: packet.icmpType, icmpCode: packet.icmpCode)
        }

        fileprivate func withPacket<T>(_ ask: (UnsafePointer<EngfPacket>) -> T) -> T {
            source.withUnsafeBufferPointer { source in
                destination.withUnsafeBufferPointer { destination in
                    payload.withUnsafeBufferPointer { payload in
                        var packet = EngfPacket()
                        packet.source = source.baseAddress; packet.source_length = source.count
                        packet.destination = destination.baseAddress; packet.destination_length = destination.count
                        packet.payload = payload.baseAddress; packet.payload_length = payload.count
                        packet.source_port = srcPort; packet.destination_port = dstPort
                        packet.icmp_type = icmpType.map(Int16.init) ?? -1; packet.icmp_code = icmpCode.map(Int16.init) ?? -1
                        packet.transport = transport
                        packet.direction = flowDirection.map { $0 == .toServer ? 1 : 2 } ?? 0
                        packet.state = flowState.map { $0 == .established ? 1 : 2 } ?? 0
                        return ask(&packet)
                    }
                }
            }
        }
    }

    public func matches(_ packet: CapturePacket) -> Bool { matches(Subject(packet)) }

    public func matches(_ subject: Subject) -> Bool {
        subject.withPacket { engf_inspect_signatures_match(signatures.handle, index, $0, subject.prefilter) }
    }
}

private final class PacketSignatures: @unchecked Sendable {
    let handle = engf_inspect_signatures_new()

    var inconclusiveScans: UInt64 { engf_inspect_signatures_inconclusive(handle) }

    deinit { engf_inspect_signatures_free(handle) }
}

public struct PacketRuleLine: Sendable, Hashable, Identifiable {
    public var line: String
    public var sid: Int
    public var message: String
    public var priority: Int
    public var action: String
    public var id: String { line }
}

public struct PacketRuleSet: Sendable {
    public struct Skipped: Sendable, Hashable {
        public var line: Int
        public var reason: String
    }

    public static let maximumRules = 20_000
    public static let maximumBytes = 8 * 1_048_576

    public private(set) var rules: [PacketRule] = []
    public private(set) var skipped: [Skipped] = []

    private let signatures = PacketSignatures()

    public var inconclusiveScans: UInt64 { signatures.inconclusiveScans }

    var library: OpaquePointer { signatures.handle }

    public init(text: String) {
        for (number, raw) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if rules.count >= Self.maximumRules {
                skipped.append(Skipped(line: number + 1, reason: tr("more than \(Self.maximumRules) rules")))
                break
            }
            do {
                rules.append(try Self.parse(line, into: signatures, at: rules.count))
            } catch {
                skipped.append(Skipped(line: number + 1, reason: error.reason))
            }
        }
    }

    public static func supportedLines(in text: String, limit: Int) -> [PacketRuleLine] {
        var out: [PacketRuleLine] = []
        let signatures = PacketSignatures()
        for raw in text.split(whereSeparator: \.isNewline) where out.count < limit {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#"), let rule = try? parse(line, into: signatures, at: out.count) else { continue }
            out.append(PacketRuleLine(line: line, sid: rule.sid, message: rule.message, priority: rule.priority, action: rule.action))
        }
        return out
    }


    private struct Unsupported: Error {
        var reason: String
    }

    private static func parse(_ line: String, into signatures: PacketSignatures, at index: Int) throws(Unsupported) -> PacketRule {
        var line = line
        let starts = line.utf8.allSatisfy { $0 < 0x80 } ? nil : line.flatMap { [1] + [UInt8](repeating: 0, count: $0.utf8.count - 1) }
        var text = [UInt8](repeating: 0, count: line.utf8.count)
        let read = line.withUTF8 { line in
            if let starts { return engf_inspect_signatures_add(signatures.handle, line.baseAddress, starts, line.count, &text) }
            return engf_inspect_signatures_add(signatures.handle, line.baseAddress, nil, line.count, &text)
        }
        let first = String(decoding: text.prefix(read.first_length), as: UTF8.self)
        let second = String(decoding: text.dropFirst(read.first_length).prefix(read.second_length), as: UTF8.self)
        guard read.problem == 0 else { throw Unsupported(reason: reason(read.problem, first, second)) }
        return PacketRule(action: actions[Int(read.action)], message: first, sid: Int(read.sid), priority: Int(read.priority), classtype: second,
                          ignoresFlow: read.ignores_flow, flowDirection: read.direction == 1 ? .toServer : read.direction == 2 ? .toClient : nil,
                          flowState: read.state == 1 ? .established : read.state == 2 ? .notEstablished : nil, isICMP: read.transport == 3, signatures: signatures, index: index)
    }

    private static let actions = ["alert", "drop", "reject", "pass"]

    private static func reason(_ problem: UInt8, _ what: String, _ value: String) -> String {
        switch problem {
        case 1: tr("not a rule")
        case 2: tr("header is not “action protocol source port direction destination port”")
        case 3: tr("unknown action \(what)")
        case 4: tr("protocol \(what) is not supported")
        case 5: tr("unknown direction \(what)")
        case 6: tr("nested lists are not supported")
        case 7: tr("address \(what) is not supported")
        case 8: tr("port \(what) is not supported")
        case 9: tr("an option is not closed")
        case 10: tr("\(what) needs a number")
        case 11: tr("\(what) comes before any content")
        case 12: tr("\(what) \(value) is out of range")
        case 13: tr("flow names both directions")
        case 14: tr("content is not quoted")
        case 15: tr("content has odd hex")
        case 16: tr("content has bad hex")
        case 17: tr("content is empty or unfinished")
        case 18: tr("\(what) \(value) is not supported")
        case 20: tr("flow names both established and not_established")
        default: tr("option \(what) is not supported")
        }
    }


    func matching(_ subject: PacketRule.Subject, distinct: Bool = false, limit: Int = .max) -> [PacketRule] {
        guard !rules.isEmpty else { return [] }
        let found = [UInt32](unsafeUninitializedCapacity: min(limit, rules.count)) { out, count in
            count = min(out.count, subject.withPacket { engf_inspect_signatures_scan(signatures.handle, $0, distinct, out.baseAddress, out.count) })
        }
        return found.compactMap { rules.indices.contains(Int($0)) ? rules[Int($0)] : nil }
    }

    public struct Match: Sendable, Hashable, Identifiable {
        public var sid: Int
        public var message: String
        public var action: String
        public var priority: Int
        public var source: String
        public var destination: String
        public var packets: Int
        public var id: String { "\(sid)|\(message)|\(source)|\(destination)" }

        public var line: String {
            stored("\(message) (sid \(String(sid)), priority \(String(priority)), \(action)): \(source) → \(destination), \(packets) packets")
        }
    }

    public struct Scanner: Sendable {
        public static let maximumMatches = 500
        fileprivate let rules: PacketRuleSet
        private var order: [String] = []
        private var byID: [String: Match] = [:]

        fileprivate init(rules: PacketRuleSet) { self.rules = rules }

        public var matches: [Match] {
            order.compactMap { byID[$0] }.enumerated()
                .sorted { ($0.element.priority, $0.offset) < ($1.element.priority, $1.offset) }
                .map(\.element)
        }

        public mutating func consume(_ packet: CapturePacket) {
            for rule in rules.matching(PacketRule.Subject(packet)) {
                var match = Match(sid: rule.sid, message: rule.message, action: rule.action, priority: rule.priority,
                                  source: packet.srcIP, destination: "\(packet.dstIP):\(packet.dstPort)", packets: 1)
                if byID[match.id] != nil {
                    byID[match.id]?.packets += 1
                } else if order.count < Self.maximumMatches {
                    order.append(match.id)
                    match.packets = 1
                    byID[match.id] = match
                }
            }
        }
    }

    public func scanner() -> Scanner { Scanner(rules: self) }

    public func matches(in capture: Data) -> [Match] {
        var scan = scanner()
        _ = PcapSignals.packets(capture) { scan.consume($0) }
        return scan.matches
    }
}
