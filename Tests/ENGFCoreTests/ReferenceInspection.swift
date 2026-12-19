import Foundation
@testable import ENGFCore


enum ReferenceProtocolIdentifier {
    static let maximumBytes = 2048
    static let maximumDetail = 64

    typealias Result = ProtocolIdentifier.Result

    static func identify(_ input: [UInt8], outbound: Bool, datagram: Bool, limit: Int = maximumBytes,
                                incoming: Bool = false) -> Result {
        let bytes = input.prefix(max(0, limit))
        if datagram { return .identified(IdentifiedProtocol(kind: quic(bytes) ?? .unknown, detail: quicDetail(bytes))) }
        if let tls = tls(bytes, fromClient: outbound == !incoming, limit: limit) { return tls }
        let found = (outbound == !incoming) ? clientFirst(bytes) : serverFirst(bytes)
        return .identified(found ?? IdentifiedProtocol(kind: .unknown))
    }


    private static func tls(_ bytes: ArraySlice<UInt8>, fromClient: Bool, limit: Int) -> Result? {
        if bytes.count < 3, bytes.first == 0x16, bytes.count == 1 || bytes[bytes.startIndex + 1] == 0x03 { return .needsBytes(5) }
        guard bytes.count >= 3, bytes[bytes.startIndex] == 0x16, bytes[bytes.startIndex + 1] == 0x03,
              bytes[bytes.startIndex + 2] <= 0x04 else { return nil }
        let start = bytes.startIndex
        guard bytes.count >= 5 else { return .needsBytes(5) }
        let length = Int(bytes[start + 3]) << 8 | Int(bytes[start + 4])
        guard length > 0, length <= maximumRecord else { return nil }
        let total = 5 + length
        let version = recordVersion(bytes[start + 2])
        guard bytes.count >= total else {
            if total > limit { return .identified(IdentifiedProtocol(kind: .tls, detail: version)) }
            return .needsBytes(total)
        }
        guard fromClient, let hello = TlsFingerprint.clientHello(bytes[start ..< start + total]) else {
            let server = fromClient ? nil : TlsFingerprint.serverHelloVersion(bytes[start ..< start + total])
            return .identified(IdentifiedProtocol(kind: .tls, detail: server.map(versionText) ?? version))
        }
        var parts = [versionText(hello.version)]
        if let alpn = hello.alpnProtocols.first.map(printable), !alpn.isEmpty { parts.append(alpn) }
        return .identified(IdentifiedProtocol(kind: .tls, detail: parts.joined(separator: ", "),
                                              serverName: hello.sni.flatMap(validServerName)))
    }

    static let maximumRecord = 16_384

    private static func recordVersion(_ minor: UInt8) -> String? {
        minor == 0 ? "SSL 3.0" : nil
    }

    private static func versionText(_ version: UInt16) -> String {
        switch version {
        case 0x0304: "1.3"
        case 0x0303: "1.2"
        case 0x0302: "1.1"
        case 0x0301: "1.0"
        case 0x0300: "SSL 3.0"
        default: "unknown version"
        }
    }

    private static func validServerName(_ sni: String) -> String? {
        let name = DomainName.normalize(sni)
        guard !name.isEmpty, IPAddress(name) == nil, DomainName.isValid(name) else { return nil }
        return name
    }


    private static let methods = ["GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"]
        .map { Array($0.utf8) + [0x20] }
    private static let http2Preface = Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
    private static let bitTorrentHeader = [UInt8(19)] + Array("BitTorrent protocol".utf8)

    private static func clientFirst(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        if let ssh = ssh(bytes) { return ssh }
        if starts(bytes, with: http2Preface) || (bytes.count >= 4 && starts(http2Preface[...], with: Array(bytes))) {
            return IdentifiedProtocol(kind: .http2)
        }
        if let method = methods.first(where: { starts(bytes, with: $0) }) {
            return IdentifiedProtocol(kind: .http, detail: String(decoding: method.dropLast(), as: UTF8.self))
        }
        if starts(bytes, with: bitTorrentHeader) { return IdentifiedProtocol(kind: .bitTorrent) }
        if let found = rdp(bytes, request: true) ?? smb(bytes) ?? mqtt(bytes) ?? modbus(bytes) ?? dns(bytes, query: true) {
            return found
        }
        if startsCaseless(bytes, with: "EHLO ") || startsCaseless(bytes, with: "HELO ") { return IdentifiedProtocol(kind: .smtp) }
        if startsCaseless(bytes, with: "USER ") { return IdentifiedProtocol(kind: .ftp) }
        return nil
    }


    private static func serverFirst(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        if let ssh = ssh(bytes) { return ssh }
        if starts(bytes, with: Array("HTTP/1.".utf8)) { return IdentifiedProtocol(kind: .http, detail: line(bytes, max: 12)) }
        if starts(bytes, with: bitTorrentHeader) { return IdentifiedProtocol(kind: .bitTorrent) }
        if starts(bytes, with: Array("+OK".utf8)) { return IdentifiedProtocol(kind: .pop3) }
        if starts(bytes, with: Array("* OK".utf8)) || starts(bytes, with: Array("* PREAUTH".utf8)) {
            return IdentifiedProtocol(kind: .imap)
        }
        if starts(bytes, with: Array("220".utf8)), bytes.count >= 4, bytes[bytes.startIndex + 3] == 0x20 || bytes[bytes.startIndex + 3] == 0x2D {
            let first = (line(bytes, max: 512) ?? "").uppercased()
            if first.contains("SMTP") { return IdentifiedProtocol(kind: .smtp) }
            if first.contains("FTP") { return IdentifiedProtocol(kind: .ftp) }
            if first.contains("MAIL") { return IdentifiedProtocol(kind: .smtp) }
        }
        return rdp(bytes, request: false) ?? smb(bytes) ?? dns(bytes, query: false)
    }


    private static func ssh(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        guard starts(bytes, with: Array("SSH-2.0-".utf8)) || starts(bytes, with: Array("SSH-1.99-".utf8)) else { return nil }
        return IdentifiedProtocol(kind: .ssh, detail: line(bytes, max: maximumDetail))
    }

    private static func rdp(_ bytes: ArraySlice<UInt8>, request: Bool) -> IdentifiedProtocol? {
        guard bytes.count >= 6 else { return nil }
        let s = bytes.startIndex
        let length = Int(bytes[s + 2]) << 8 | Int(bytes[s + 3])
        guard bytes[s] == 0x03, bytes[s + 1] == 0x00, length >= 7, Int(bytes[s + 4]) + 5 <= length,
              bytes[s + 5] == (request ? 0xE0 : 0xD0) else { return nil }
        return IdentifiedProtocol(kind: .rdp)
    }

    private static func smb(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        guard bytes.count >= 8, bytes[bytes.startIndex] == 0x00 else { return nil }
        let s = bytes.startIndex + 4
        guard bytes[s + 1] == 0x53, bytes[s + 2] == 0x4D, bytes[s + 3] == 0x42 else { return nil }
        switch bytes[s] {
        case 0xFF: return IdentifiedProtocol(kind: .smb, detail: "SMB1")
        case 0xFE: return IdentifiedProtocol(kind: .smb, detail: "SMB2 or later")
        default: return nil
        }
    }

    private static func mqtt(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        guard bytes.first == 0x10 else { return nil }
        var at = bytes.startIndex + 1
        var lengthBytes = 0
        while at < bytes.endIndex, lengthBytes < 4 {
            let byte = bytes[at]
            at += 1; lengthBytes += 1
            if byte & 0x80 == 0 { break }
        }
        guard lengthBytes > 0, at < bytes.endIndex, bytes[at - 1] & 0x80 == 0 else { return nil }
        let rest = bytes[at...]
        if starts(rest, with: [0x00, 0x04] + Array("MQTT".utf8)) {
            let level = rest.count > 6 ? rest[rest.startIndex + 6] : 0
            return IdentifiedProtocol(kind: .mqtt, detail: level == 5 ? "5" : level == 4 ? "3.1.1" : nil)
        }
        if starts(rest, with: [0x00, 0x06] + Array("MQIsdp".utf8)) { return IdentifiedProtocol(kind: .mqtt, detail: "3.1") }
        return nil
    }

    private static let modbusFunctions: Set<UInt8> = [1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43]

    private static func modbus(_ bytes: ArraySlice<UInt8>) -> IdentifiedProtocol? {
        guard bytes.count >= 8 else { return nil }
        let s = bytes.startIndex
        let length = Int(bytes[s + 4]) << 8 | Int(bytes[s + 5])
        guard bytes[s + 2] == 0, bytes[s + 3] == 0, (2 ... 254).contains(length), 6 + length <= bytes.count,
              modbusFunctions.contains(bytes[s + 7]) else { return nil }
        return IdentifiedProtocol(kind: .modbus)
    }

    private static func dns(_ bytes: ArraySlice<UInt8>, query: Bool) -> IdentifiedProtocol? {
        guard bytes.count >= 17 else { return nil }
        let s = bytes.startIndex
        let length = Int(bytes[s]) << 8 | Int(bytes[s + 1])
        let flags = bytes[s + 4]
        let isResponse = flags & 0x80 != 0, opcode = (flags >> 3) & 0x0F
        let questions = Int(bytes[s + 6]) << 8 | Int(bytes[s + 7])
        let answers = Int(bytes[s + 8]) << 8 | Int(bytes[s + 9])
        let authority = Int(bytes[s + 10]) << 8 | Int(bytes[s + 11])
        let firstLabel = bytes[s + 14]
        guard length >= 17, isResponse != query, opcode == 0, questions == 1, firstLabel <= 63 else { return nil }
        if query, answers != 0 || authority != 0 { return nil }
        return IdentifiedProtocol(kind: .dnsOverTCP)
    }

    private static func quic(_ bytes: ArraySlice<UInt8>) -> ApplicationProtocol? {
        guard bytes.count >= 7 else { return nil }
        let s = bytes.startIndex
        let first = bytes[s]
        guard first & 0x80 != 0 else { return nil }
        let version = UInt32(bytes[s + 1]) << 24 | UInt32(bytes[s + 2]) << 16 | UInt32(bytes[s + 3]) << 8 | UInt32(bytes[s + 4])
        let destinationLength = Int(bytes[s + 5])
        guard destinationLength <= 20, 6 + destinationLength < bytes.count else { return nil }
        switch version {
        case 0: return .quic
        case 0x0000_0001, 0x6B33_43CF: return first & 0x40 != 0 ? .quic : nil
        default: return version & 0xFFFF_FF00 == 0xFF00_0000 && first & 0x40 != 0 ? .quic : nil
        }
    }

    private static func quicDetail(_ bytes: ArraySlice<UInt8>) -> String? {
        guard quic(bytes) != nil else { return nil }
        let s = bytes.startIndex
        let version = UInt32(bytes[s + 1]) << 24 | UInt32(bytes[s + 2]) << 16 | UInt32(bytes[s + 3]) << 8 | UInt32(bytes[s + 4])
        let type = (bytes[s] >> 4) & 0x03
        switch version {
        case 0: return "version negotiation"
        case 0x0000_0001: return type == 0 ? "v1, Initial" : "v1"
        case 0x6B33_43CF: return type == 1 ? "v2, Initial" : "v2"
        default: return "draft"
        }
    }


    private static func starts(_ bytes: ArraySlice<UInt8>, with prefix: [UInt8]) -> Bool {
        bytes.count >= prefix.count && bytes.prefix(prefix.count).elementsEqual(prefix)
    }

    private static func startsCaseless(_ bytes: ArraySlice<UInt8>, with prefix: String) -> Bool {
        let wanted = Array(prefix.utf8)
        guard bytes.count >= wanted.count else { return false }
        return zip(bytes.prefix(wanted.count), wanted).allSatisfy { lower($0) == lower($1) }
    }

    private static func lower(_ byte: UInt8) -> UInt8 { (65 ... 90).contains(byte) ? byte + 32 : byte }

    private static func line(_ bytes: ArraySlice<UInt8>, max: Int) -> String? {
        let first = bytes.prefix { $0 != 0x0D && $0 != 0x0A }.prefix(max)
        let text = printable(String(decoding: first, as: UTF8.self))
        return text.isEmpty ? nil : text
    }

    static func printable(_ text: String) -> String {
        String(String.UnicodeScalarView(text.unicodeScalars.filter { (0x20 ... 0x7E).contains($0.value) }).prefix(maximumDetail))
            .trimmingCharacters(in: .whitespaces)
    }
}

extension CompiledBytePattern {
    func referenceMatches(_ data: [UInt8]) -> Bool {
        let n = bytes.count
        let available = min(data.count, BytePattern.window)
        guard n > 0, available >= n else { return false }
        let lastStart = min(last, available - n)
        guard first <= lastStart else { return false }
        for start in first...lastStart {
            var index = 0
            while index < n, data[start + index] & mask[index] == bytes[index] & mask[index] { index += 1 }
            if index == n { return true }
        }
        return false
    }
}

struct ReferencePacketRule: Sendable, Hashable {
    enum FlowDirection: Sendable, Hashable {
        case toServer, toClient
    }

    enum FlowState: Sendable, Hashable {
        case established, notEstablished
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

    var action: String
    var transport: String
    var source = AddressSet(), destination = AddressSet()
    var sourcePorts = PortSet(), destinationPorts = PortSet()
    var bothDirections = false
    var contents: [Content] = []
    var size: ClosedRange<Int>?
    var icmpType: UInt8?, icmpCode: UInt8?
    var message = ""
    var sid = 0
    var priority = 3
    var classtype = ""
    var ignoresFlow = false
    var flowDirection: FlowDirection?
    var flowState: FlowState?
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

    static let prefilterFrom = 16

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

    struct Subject: Sendable {
        var transport: String
        var srcIP: IPAddress?, dstIP: IPAddress?
        var srcPort: UInt16, dstPort: UInt16
        var payload: [UInt8]
        var lowered: [UInt8]
        var icmpType: UInt8?, icmpCode: UInt8?
        var flowDirection: FlowDirection?
        var flowState: FlowState?
        var pairs: (exact: PairSet, caseless: PairSet?)?

        init(transport: String, srcIP: String, dstIP: String, srcPort: UInt16, dstPort: UInt16, payload: [UInt8],
                    icmpType: UInt8? = nil, icmpCode: UInt8? = nil, flowDirection: FlowDirection? = nil,
                    flowState: FlowState? = nil, caseless: Bool = true, prefilter: Bool = false) {
            self.flowDirection = flowDirection
            self.flowState = flowState
            self.transport = transport.lowercased()
            self.srcIP = IPAddress(srcIP); self.dstIP = IPAddress(dstIP)
            self.srcPort = srcPort; self.dstPort = dstPort
            self.payload = payload
            self.lowered = caseless ? payload.map(ReferencePacketRule.lower) : []
            self.icmpType = icmpType; self.icmpCode = icmpCode
            if prefilter, payload.count > 1 { pairs = (PairSet(payload), caseless ? PairSet(lowered) : nil) }
        }

        init(_ packet: CapturePacket, caseless: Bool = true, prefilter: Bool = false) {
            self.init(transport: packet.transport, srcIP: packet.srcIP, dstIP: packet.dstIP, srcPort: packet.srcPort,
                      dstPort: packet.dstPort, payload: packet.payload, icmpType: packet.icmpType, icmpCode: packet.icmpCode,
                      caseless: caseless, prefilter: prefilter)
        }
    }

    var isCaseless: Bool { contents.contains(where: \.nocase) }

    func matches(_ packet: CapturePacket) -> Bool {
        matches(Subject(packet, caseless: isCaseless))
    }

    func matches(_ subject: Subject) -> Bool {
        switch transport {
        case "ip": break
        case "icmp": guard subject.transport.hasPrefix("icmp") else { return false }
        default: guard subject.transport == transport else { return false }
        }
        if let wanted = flowDirection, let actual = subject.flowDirection, wanted != actual { return false }
        if let wanted = flowState, let actual = subject.flowState, wanted != actual { return false }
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

struct ReferencePacketRuleSet: Sendable {
    struct Skipped: Sendable, Hashable {
        var line: Int
        var reason: String
    }

    static let maximumRules = 20_000
    static let maximumBytes = 8 * 1_048_576

    private(set) var rules: [ReferencePacketRule] = []
    private(set) var skipped: [Skipped] = []

    init(text: String) {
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


    private struct Unsupported: Error {
        var reason: String
        init(_ reason: String) { self.reason = reason }
    }

    private static func parse(_ line: String) throws(Unsupported) -> ReferencePacketRule {
        guard let open = line.firstIndex(of: "("), line.hasSuffix(")") else { throw Unsupported("not a rule") }
        let header = tokens(String(line[..<open]))
        guard header.count == 7 else { throw Unsupported("header is not “action protocol source port direction destination port”") }
        guard ["alert", "drop", "reject", "pass"].contains(header[0]) else { throw Unsupported("unknown action \(header[0])") }
        guard ["tcp", "udp", "icmp", "ip"].contains(header[1]) else { throw Unsupported("protocol \(header[1]) is not supported") }
        guard header[4] == "->" || header[4] == "<>" else { throw Unsupported("unknown direction \(header[4])") }
        var rule = ReferencePacketRule(action: header[0], transport: header[1])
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

    private static func addresses(_ text: String) throws(Unsupported) -> ReferencePacketRule.AddressSet {
        var set = ReferencePacketRule.AddressSet()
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

    private static func ports(_ text: String) throws(Unsupported) -> ReferencePacketRule.PortSet {
        var set = ReferencePacketRule.PortSet()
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

    private static func apply(_ name: String, _ value: String, to rule: inout ReferencePacketRule) throws(Unsupported) {
        func number() throws(Unsupported) -> Int {
            guard let n = Int(value) else { throw Unsupported("\(name) needs a number") }
            return n
        }
        func position(_ allowed: ClosedRange<Int>, _ set: (inout ReferencePacketRule.Content, Int) -> Void) throws(Unsupported) {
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
            var seen = Set<ReferencePacketRule.FlowDirection>(rule.flowDirection.map { [$0] } ?? [])
            var states = Set<ReferencePacketRule.FlowState>(rule.flowState.map { [$0] } ?? [])
            for keyword in value.split(separator: ",", omittingEmptySubsequences: false).map({ $0.trimmingCharacters(in: .whitespaces).lowercased() }) {
                switch keyword {
                case "to_server", "from_client": seen.insert(.toServer)
                case "to_client", "from_server": seen.insert(.toClient)
                case "established": states.insert(.established)
                case "not_established": states.insert(.notEstablished)
                case "stateless", "": break
                default: rule.ignoresFlow = true
                }
                guard seen.count < 2 else { throw Unsupported("flow names both directions") }
                guard states.count < 2 else { throw Unsupported("flow names both established and not_established") }
            }
            rule.flowDirection = seen.first
            rule.flowState = states.first
        case "content":
            let negated = value.hasPrefix("!")
            rule.contents.append(.init(bytes: try bytes(negated ? String(value.dropFirst()) : value), negated: negated))
        case "nocase":
            guard !rule.contents.isEmpty else { throw Unsupported("nocase comes before any content") }
            rule.contents[rule.contents.count - 1].nocase = true
            rule.contents[rule.contents.count - 1].bytes = rule.contents[rule.contents.count - 1].bytes.map(ReferencePacketRule.lower)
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
}
