import Foundation

public struct PacketRule: Sendable, Hashable {
    public enum FlowDirection: Sendable, Hashable {
        case toServer, toClient
    }

    struct AddressSet: Sendable, Hashable {
        var included: [CIDR] = [], excluded: [CIDR] = []
        var isAny: Bool { included.isEmpty && excluded.isEmpty }
        func contains(_ address: String) -> Bool { contains(ip: isAny ? nil : IPAddress(address)) }
        func contains(ip: IPAddress?) -> Bool {
            guard !isAny else { return true }
            guard let ip else { return false }
            if excluded.contains(where: { $0.contains(ip) }) { return false }
            return included.isEmpty || included.contains { $0.contains(ip) }
        }
    }

    struct PortSet: Sendable, Hashable {
        var included: [ClosedRange<UInt16>] = [], excluded: [ClosedRange<UInt16>] = []
        func contains(_ port: UInt16) -> Bool {
            if excluded.contains(where: { $0.contains(port) }) { return false }
            return included.isEmpty || included.contains { $0.contains(port) }
        }
    }

    struct Content: Sendable, Hashable {
        var bytes: [UInt8]
        var negated = false, nocase = false
        var offset: Int?, depth: Int?, distance: Int?, within: Int?
    }

    public var action: String
    var transport: String
    var source = AddressSet(), destination = AddressSet()
    var sourcePorts = PortSet(), destinationPorts = PortSet()
    var bothDirections = false
    var contents: [Content] = []
    var size: ClosedRange<Int>?
    var icmpType: UInt8?, icmpCode: UInt8?
    public var message = ""
    public var sid = 0
    public var priority = 3
    public var classtype = ""
    public var ignoresFlow = false
    var flowDirection: FlowDirection?
    var exactPairs: [UInt16] = [], caselessPairs: [UInt16] = []

    struct PairSet: Sendable {
        private var words = [UInt64](repeating: 0, count: 1024)

        init(_ bytes: [UInt8]) {
            guard bytes.count > 1 else { return }
            words.withUnsafeMutableBufferPointer { w in
                var previous = UInt16(bytes[0])
                for byte in bytes.dropFirst() {
                    let pair = previous << 8 | UInt16(byte)
                    w[Int(pair >> 6)] |= 1 << UInt64(pair & 63)
                    previous = UInt16(byte)
                }
            }
        }

        func containsAll(_ pairs: [UInt16]) -> Bool {
            pairs.allSatisfy { words[Int($0 >> 6)] & (1 << UInt64($0 & 63)) != 0 }
        }
    }

    public static let prefilterFrom = 16

    private static let maximumPairs = 16

    mutating func preparePrefilter() {
        var exact = Set<UInt16>(), caseless = Set<UInt16>()
        for content in contents where !content.negated && content.bytes.count > 1 {
            for i in 1 ..< content.bytes.count {
                let pair = UInt16(content.bytes[i - 1]) << 8 | UInt16(content.bytes[i])
                if content.nocase { caseless.insert(pair) } else { exact.insert(pair) }
            }
        }
        exactPairs = Array(exact.sorted().prefix(Self.maximumPairs))
        caselessPairs = Array(caseless.sorted().prefix(Self.maximumPairs))
    }

    public struct Subject: Sendable {
        var transport: String
        var srcIP: IPAddress?, dstIP: IPAddress?
        var srcPort: UInt16, dstPort: UInt16
        var payload: [UInt8]
        var lowered: [UInt8]
        var icmpType: UInt8?, icmpCode: UInt8?
        var flowDirection: FlowDirection?
        var pairs: (exact: PairSet, caseless: PairSet?)?

        public init(transport: String, srcIP: String, dstIP: String, srcPort: UInt16, dstPort: UInt16, payload: [UInt8],
                    icmpType: UInt8? = nil, icmpCode: UInt8? = nil, flowDirection: FlowDirection? = nil,
                    caseless: Bool = true, prefilter: Bool = false) {
            self.flowDirection = flowDirection
            self.transport = transport.lowercased()
            self.srcIP = IPAddress(srcIP); self.dstIP = IPAddress(dstIP)
            self.srcPort = srcPort; self.dstPort = dstPort
            self.payload = payload
            self.lowered = caseless ? payload.map(PacketRule.lower) : []
            self.icmpType = icmpType; self.icmpCode = icmpCode
            if prefilter, payload.count > 1 { pairs = (PairSet(payload), caseless ? PairSet(lowered) : nil) }
        }

        public init(_ packet: CapturePacket, caseless: Bool = true, prefilter: Bool = false) {
            self.init(transport: packet.transport, srcIP: packet.srcIP, dstIP: packet.dstIP, srcPort: packet.srcPort,
                      dstPort: packet.dstPort, payload: packet.payload, icmpType: packet.icmpType, icmpCode: packet.icmpCode,
                      caseless: caseless, prefilter: prefilter)
        }
    }

    public var isCaseless: Bool { contents.contains(where: \.nocase) }

    public func matches(_ packet: CapturePacket) -> Bool {
        matches(Subject(packet, caseless: isCaseless))
    }

    public func matches(_ subject: Subject) -> Bool {
        switch transport {
        case "ip": break
        case "icmp": guard subject.transport.hasPrefix("icmp") else { return false }
        default: guard subject.transport == transport else { return false }
        }
        if let wanted = flowDirection, let actual = subject.flowDirection, wanted != actual { return false }
        let forward = sourcePorts.contains(subject.srcPort) && destinationPorts.contains(subject.dstPort)
            && source.contains(ip: subject.srcIP) && destination.contains(ip: subject.dstIP)
        let backward = bothDirections && sourcePorts.contains(subject.dstPort) && destinationPorts.contains(subject.srcPort)
            && source.contains(ip: subject.dstIP) && destination.contains(ip: subject.srcIP)
        guard forward || backward else { return false }
        if let size, !size.contains(subject.payload.count) { return false }
        if let icmpType, subject.icmpType != icmpType { return false }
        if let icmpCode, subject.icmpCode != icmpCode { return false }
        guard !contents.isEmpty else { return true }
        if isCaseless, subject.lowered.count != subject.payload.count { return false }
        if let pairs = subject.pairs {
            guard pairs.exact.containsAll(exactPairs), pairs.caseless?.containsAll(caselessPairs) ?? caselessPairs.isEmpty else { return false }
        }
        var budget = 4096
        return find(0, after: 0, in: subject.payload, lowered: subject.lowered, budget: &budget)
    }

    private func find(_ index: Int, after previousEnd: Int, in payload: [UInt8], lowered: [UInt8], budget: inout Int) -> Bool {
        guard index < contents.count else { return true }
        let c = contents[index]
        let data = c.nocase ? lowered : payload
        let needle = c.bytes
        let relative = c.distance != nil || c.within != nil
        let relativeStart = Self.saturatingAdd(previousEnd, c.distance ?? 0)
        let start = relative ? relativeStart : (c.offset ?? 0)
        var end = data.count
        if relative, let within = c.within { end = min(end, Self.saturatingAdd(relativeStart, within)) }
        if !relative, let depth = c.depth { end = min(end, Self.saturatingAdd(c.offset ?? 0, depth)) }
        var position = max(0, start)
        while let found = Self.firstIndex(of: needle, in: data, from: position, to: end) {
            if c.negated { return false }
            if find(index + 1, after: found + needle.count, in: payload, lowered: lowered, budget: &budget) { return true }
            budget -= 1
            if budget <= 0 { return false }
            position = found + 1
        }
        return c.negated && find(index + 1, after: previousEnd, in: payload, lowered: lowered, budget: &budget)
    }

    private static func firstIndex(of needle: [UInt8], in data: [UInt8], from start: Int, to end: Int) -> Int? {
        let end = min(end, data.count)
        guard start >= 0, !needle.isEmpty, end - start >= needle.count else { return nil }
        return data.withUnsafeBytes { hay -> Int? in
            needle.withUnsafeBytes { wanted -> Int? in
                guard let base = hay.baseAddress, let key = wanted.baseAddress,
                      let found = memmem(base + start, end - start, key, wanted.count) else { return nil }
                return base.distance(to: UnsafeRawPointer(found))
            }
        }
    }

    private static func saturatingAdd(_ a: Int, _ b: Int) -> Int {
        let (sum, overflow) = a.addingReportingOverflow(b)
        return overflow ? (b < 0 ? Int.min : Int.max) : sum
    }

    static func lower(_ byte: UInt8) -> UInt8 { (65 ... 90).contains(byte) ? byte + 32 : byte }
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

    public init(text: String) {
        for (number, raw) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).enumerated() {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if rules.count >= Self.maximumRules {
                skipped.append(Skipped(line: number + 1, reason: "more than \(Self.maximumRules) rules"))
                break
            }
            do {
                rules.append(try Self.parse(line))
            } catch {
                skipped.append(Skipped(line: number + 1, reason: error.reason))
            }
        }
    }

    public static func supportedLines(in text: String, limit: Int) -> [PacketRuleLine] {
        var out: [PacketRuleLine] = []
        for raw in text.split(whereSeparator: \.isNewline) where out.count < limit {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#"), let rule = try? parse(line) else { continue }
            out.append(PacketRuleLine(line: line, sid: rule.sid, message: rule.message, priority: rule.priority, action: rule.action))
        }
        return out
    }


    private struct Unsupported: Error {
        var reason: String
        init(_ reason: String) { self.reason = reason }
    }

    private static func parse(_ line: String) throws(Unsupported) -> PacketRule {
        guard let open = line.firstIndex(of: "("), line.hasSuffix(")") else { throw Unsupported("not a rule") }
        let header = tokens(String(line[..<open]))
        guard header.count == 7 else { throw Unsupported("header is not “action protocol source port direction destination port”") }
        guard ["alert", "drop", "reject", "pass"].contains(header[0]) else { throw Unsupported("unknown action \(header[0])") }
        guard ["tcp", "udp", "icmp", "ip"].contains(header[1]) else { throw Unsupported("protocol \(header[1]) is not supported") }
        guard header[4] == "->" || header[4] == "<>" else { throw Unsupported("unknown direction \(header[4])") }
        var rule = PacketRule(action: header[0], transport: header[1])
        rule.source = try addresses(header[2])
        rule.sourcePorts = try ports(header[3])
        rule.bothDirections = header[4] == "<>"
        rule.destination = try addresses(header[5])
        rule.destinationPorts = try ports(header[6])
        for (name, value) in try options(String(line[line.index(after: open) ..< line.index(before: line.endIndex)])) {
            try apply(name, value, to: &rule)
        }
        rule.preparePrefilter()
        return rule
    }

    private static func tokens(_ header: String) -> [String] {
        var out: [String] = [], current = "", depth = 0
        for ch in header {
            if ch == "[" { depth += 1 }
            if ch == "]" { depth -= 1 }
            if ch == " " || ch == "\t" {
                if depth == 0, !current.isEmpty { out.append(current); current = "" }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty { out.append(current) }
        return out
    }

    static let homeNetwork = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
                              "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "::1/128", "ff00::/8"]
        .compactMap(CIDR.init)

    private static func items(_ text: String) throws(Unsupported) -> [(value: String, negated: Bool)] {
        var body = text
        var allNegated = false
        if body.hasPrefix("!") { allNegated = true; body.removeFirst() }
        if body.hasPrefix("["), body.hasSuffix("]") { body = String(body.dropFirst().dropLast()) }
        guard !body.contains("[") else { throw Unsupported("nested lists are not supported") }
        return body.split(separator: ",").map { part in
            let item = part.trimmingCharacters(in: .whitespaces)
            return item.hasPrefix("!") ? (String(item.dropFirst()), !allNegated) : (item, allNegated)
        }
    }

    private static func addresses(_ text: String) throws(Unsupported) -> PacketRule.AddressSet {
        var set = PacketRule.AddressSet()
        for (value, negated) in try items(text) {
            let networks: [CIDR]
            var isNegated = negated
            switch value {
            case "any": continue
            case "$HOME_NET": networks = homeNetwork
            case "$EXTERNAL_NET": networks = homeNetwork; isNegated.toggle()
            default:
                guard let cidr = CIDR(value) else { throw Unsupported("address \(value) is not supported") }
                networks = [cidr]
            }
            if isNegated { set.excluded += networks } else { set.included += networks }
        }
        return set
    }

    private static func ports(_ text: String) throws(Unsupported) -> PacketRule.PortSet {
        var set = PacketRule.PortSet()
        for (value, negated) in try items(text) where value != "any" {
            let ends = value.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            let low: UInt16?, high: UInt16?
            if ends.count == 1 {
                low = UInt16(ends[0]); high = low
            } else if ends.count == 2 {
                low = ends[0].isEmpty ? 0 : UInt16(ends[0]); high = ends[1].isEmpty ? .max : UInt16(ends[1])
            } else {
                low = nil; high = nil
            }
            guard let low, let high, low <= high else { throw Unsupported("port \(value) is not supported") }
            if negated { set.excluded.append(low ... high) } else { set.included.append(low ... high) }
        }
        return set
    }

    private static func options(_ body: String) throws(Unsupported) -> [(String, String)] {
        var out: [(String, String)] = [], current = "", quoted = false, escaped = false
        for ch in body {
            if escaped { current.append(ch); escaped = false; continue }
            switch ch {
            case "\\": escaped = true; current.append(ch)
            case "\"": quoted.toggle(); current.append(ch)
            case ";" where !quoted:
                let parts = current.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
                let name = parts[0].trimmingCharacters(in: .whitespaces)
                if !name.isEmpty { out.append((name, parts.count > 1 ? parts[1].trimmingCharacters(in: .whitespaces) : "")) }
                current = ""
            default: current.append(ch)
            }
        }
        guard !quoted, current.trimmingCharacters(in: .whitespaces).isEmpty else { throw Unsupported("an option is not closed") }
        return out
    }

    private static func unquoted(_ value: String) -> String {
        var text = value
        if text.hasPrefix("\""), text.hasSuffix("\""), text.count >= 2 { text = String(text.dropFirst().dropLast()) }
        var out = "", escaped = false
        for ch in text {
            if !escaped, ch == "\\" { escaped = true; continue }
            out.append(ch); escaped = false
        }
        return out
    }

    private static func bytes(_ value: String) throws(Unsupported) -> [UInt8] {
        guard value.hasPrefix("\""), value.hasSuffix("\""), value.count >= 2 else { throw Unsupported("content is not quoted") }
        var out: [UInt8] = [], hex = false, digits = "", escaped = false
        for ch in value.dropFirst().dropLast() {
            if escaped { out += [UInt8](String(ch).utf8); escaped = false; continue }
            if ch == "|" {
                guard digits.isEmpty else { throw Unsupported("content has odd hex") }
                hex.toggle()
            } else if hex {
                if ch == " " { continue }
                guard ch.isHexDigit, ch.isASCII else { throw Unsupported("content has bad hex") }
                digits.append(ch)
                if digits.count == 2, let byte = UInt8(digits, radix: 16) { out.append(byte); digits = "" }
            } else if ch == "\\" {
                escaped = true
            } else {
                out += [UInt8](String(ch).utf8)
            }
        }
        guard !hex, !out.isEmpty else { throw Unsupported("content is empty or unfinished") }
        return out
    }

    static let maximumPosition = 65_535

    private static func apply(_ name: String, _ value: String, to rule: inout PacketRule) throws(Unsupported) {
        func number() throws(Unsupported) -> Int {
            guard let n = Int(value) else { throw Unsupported("\(name) needs a number") }
            return n
        }
        func position(_ allowed: ClosedRange<Int>, _ set: (inout PacketRule.Content, Int) -> Void) throws(Unsupported) {
            guard !rule.contents.isEmpty else { throw Unsupported("\(name) comes before any content") }
            let n = try number()
            guard allowed.contains(n) else { throw Unsupported("\(name) \(value) is out of range") }
            set(&rule.contents[rule.contents.count - 1], n)
        }
        func size(_ text: some StringProtocol) -> Int? {
            guard let n = Int(text), (0 ... maximumPosition).contains(n) else { return nil }
            return n
        }
        switch name {
        case "msg": rule.message = unquoted(value)
        case "sid": rule.sid = try number()
        case "priority": rule.priority = try number()
        case "classtype": rule.classtype = value
        case "rev", "gid", "reference", "metadata", "target", "fast_pattern": break
        case "flow":
            rule.ignoresFlow = true
            var seen = Set<PacketRule.FlowDirection>()
            for keyword in value.split(separator: ",").map({ $0.trimmingCharacters(in: .whitespaces).lowercased() }) {
                switch keyword {
                case "to_server", "from_client": seen.insert(.toServer)
                case "to_client", "from_server": seen.insert(.toClient)
                default: break
                }
            }
            guard seen.count < 2 else { throw Unsupported("flow names both directions") }
            rule.flowDirection = seen.first
        case "content":
            let negated = value.hasPrefix("!")
            rule.contents.append(.init(bytes: try bytes(negated ? String(value.dropFirst()) : value), negated: negated))
        case "nocase":
            guard !rule.contents.isEmpty else { throw Unsupported("nocase comes before any content") }
            rule.contents[rule.contents.count - 1].nocase = true
            rule.contents[rule.contents.count - 1].bytes = rule.contents[rule.contents.count - 1].bytes.map(PacketRule.lower)
        case "offset": try position(0 ... maximumPosition) { $0.offset = $1 }
        case "depth": try position(0 ... maximumPosition) { $0.depth = $1 }
        case "distance": try position(-maximumPosition ... maximumPosition) { $0.distance = $1 }
        case "within": try position(0 ... maximumPosition) { $0.within = $1 }
        case "dsize":
            let ends = value.components(separatedBy: "<>")
            if ends.count == 2, let low = size(ends[0]), let high = size(ends[1]), low < high - 1 {
                rule.size = (low + 1) ... (high - 1)
            } else if value.hasPrefix(">"), let n = size(value.dropFirst()) {
                rule.size = (n + 1) ... Int.max
            } else if value.hasPrefix("<"), let n = size(value.dropFirst()), n > 0 {
                rule.size = 0 ... (n - 1)
            } else if let n = size(value) {
                rule.size = n ... n
            } else {
                throw Unsupported("dsize \(value) is not supported")
            }
        case "itype":
            guard let n = UInt8(value) else { throw Unsupported("itype \(value) is not supported") }
            rule.icmpType = n
        case "icode":
            guard let n = UInt8(value) else { throw Unsupported("icode \(value) is not supported") }
            rule.icmpCode = n
        default: throw Unsupported("option \(name) is not supported")
        }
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
            "\(message) (sid \(sid), priority \(priority), \(action)): \(source) → \(destination), \(packets) \(packets == 1 ? "packet" : "packets")"
        }
    }

    public struct Scanner: Sendable {
        public static let maximumMatches = 500
        let rules: [PacketRule]
        private var order: [String] = []
        private var byID: [String: Match] = [:]

        private let caseless: Bool

        init(rules: [PacketRule]) {
            self.rules = rules
            caseless = rules.contains(where: \.isCaseless)
        }

        public var matches: [Match] {
            order.compactMap { byID[$0] }.enumerated()
                .sorted { ($0.element.priority, $0.offset) < ($1.element.priority, $1.offset) }
                .map(\.element)
        }

        public mutating func consume(_ packet: CapturePacket) {
            let subject = PacketRule.Subject(packet, caseless: caseless, prefilter: rules.count >= PacketRule.prefilterFrom)
            for rule in rules where rule.matches(subject) {
                if rule.action == "pass" { return }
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

    public func scanner() -> Scanner {
        Scanner(rules: rules.filter { $0.action == "pass" } + rules.filter { $0.action != "pass" })
    }

    public func matches(in capture: Data) -> [Match] {
        var scan = scanner()
        _ = PcapSignals.packets(capture) { scan.consume($0) }
        return scan.matches
    }
}
