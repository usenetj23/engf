import Foundation



public enum DNSPacketError: Error, Sendable, Hashable, CustomStringConvertible {
    case tooShort(seen: Int)
    case oversized(seen: Int)
    case truncated(at: Int, needs: Int)
    case reservedLabelOctet(UInt8)
    case labelTooLong(seen: Int)
    case pointerLoop(at: Int, target: Int)
    case nameTooLong(seen: Int)
    case tooManyLabels(seen: Int)
    case embeddedDot
    case noQuestion
    case emptyLabel
    case trailingBytes(seen: Int)
    case recordTooLarge(seen: Int)
    case tooManyQuestions(seen: Int)

    public var description: String {
        switch self {
        case .tooShort(let seen): "DNS message is only \(seen) bytes, less than a header"
        case .oversized(let seen): "DNS message claims \(seen) bytes, over the \(DNSWire.maxMessageBytes) byte cap"
        case .truncated(let at, let needs): "DNS message ends at offset \(at), which needs \(needs) more bytes"
        case .reservedLabelOctet(let byte): "DNS name uses reserved label octet 0x\(String(byte, radix: 16))"
        case .labelTooLong(let seen): "DNS label is \(seen) bytes, over \(DNSWire.maxLabelBytes)"
        case .pointerLoop(let at, let target): "DNS name pointer at \(at) points to \(target), which is not behind it"
        case .nameTooLong(let seen): "DNS name is \(seen) bytes, over \(DNSWire.maxNameBytes)"
        case .tooManyLabels(let seen): "DNS name has \(seen) labels, over \(DNSWire.maxNameLabels)"
        case .embeddedDot: "DNS label contains a literal dot"
        case .noQuestion: "DNS query has no question"
        case .emptyLabel: "DNS name has an empty label"
        case .trailingBytes(let seen): "\(seen) bytes of DNS message left after the counted sections"
        case .recordTooLarge(let seen): "DNS record data is \(seen) bytes, over the 65535 byte field"
        case .tooManyQuestions(let seen): "DNS message declares \(seen) questions, far more than a real one"
        }
    }
}


public struct DNSQuestion: Sendable, Hashable {
    public var name: String
    public internal(set) var wireName: String
    public var type: DNSRecordType
    public var classCode: DNSClass

    public init(name: String, type: DNSRecordType, classCode: DNSClass = .internet) {
        self.name = name; self.wireName = name; self.type = type; self.classCode = classCode
    }

    var nameToWrite: String { DomainName.normalize(wireName) == name ? wireName : name }
}

public enum DNSRecordType: Sendable, Hashable, CustomStringConvertible {
    case a, aaaa, other(UInt16)

    public init(rawValue: UInt16) {
        switch rawValue {
        case 1: self = .a
        case 28: self = .aaaa
        default: self = .other(rawValue)
        }
    }

    public var rawValue: UInt16 {
        switch self {
        case .a: 1
        case .aaaa: 28
        case .other(let value): value
        }
    }

    public var description: String {
        switch self {
        case .a: "A"
        case .aaaa: "AAAA"
        case .other(let value): "TYPE\(value)"
        }
    }
}

extension DNSRecordType {
    public static let blockable: [(name: String, code: UInt16)] = [
        ("AAAA", 28), ("ANY", 255), ("HINFO", 13), ("HTTPS", 65), ("MX", 15), ("NULL", 10),
        ("PTR", 12), ("SRV", 33), ("SVCB", 64), ("TXT", 16),
    ]
}

public enum DNSClass: Sendable, Hashable {
    case internet, other(UInt16)

    public init(rawValue: UInt16) { self = rawValue == 1 ? .internet : .other(rawValue) }
    public var rawValue: UInt16 {
        switch self {
        case .internet: 1
        case .other(let value): value
        }
    }
}

public struct DNSResourceRecord: Sendable, Hashable {
    public var name: String
    public var type: DNSRecordType
    public var classCode: DNSClass
    public var ttl: UInt32
    public var data: [UInt8]

    public init(name: String, type: DNSRecordType, classCode: DNSClass = .internet, ttl: UInt32, data: [UInt8]) {
        self.name = name; self.type = type; self.classCode = classCode; self.ttl = ttl; self.data = data
    }

    public var address: IPAddress? {
        switch (type, data.count) {
        case (.a, 4):
            return IPAddress(data.map(String.init).joined(separator: "."))
        case (.aaaa, 16):
            let groups = stride(from: 0, to: 16, by: 2).map { String(UInt16(data[$0]) << 8 | UInt16(data[$0 + 1]), radix: 16) }
            return IPAddress(groups.joined(separator: ":"))
        default:
            return nil
        }
    }
}

public enum DNSResponseCode: UInt8, Sendable, Hashable {
    case noError = 0, formatError = 1, serverFailure = 2, notExistent = 3, notImplemented = 4, refused = 5
}

public struct DNSPacket: Sendable, Hashable {
    public var id: UInt16
    public var flags: UInt16
    public private(set) var questions: [DNSQuestion]
    public private(set) var records: [DNSResourceRecord]

    private init(uncheckedID id: UInt16, uncheckedFlags flags: UInt16, questions: [DNSQuestion], records: [DNSResourceRecord]) {
        self.id = id; self.flags = flags; self.questions = questions; self.records = records
    }

    public init(id: UInt16, flags: UInt16, questions: [DNSQuestion], records: [DNSResourceRecord] = []) throws {
        let size = try DNSWire.write(id: id, flags: flags, questions: questions, records: records).count
        guard size <= DNSWire.maxMessageBytes else { throw DNSPacketError.oversized(seen: size) }
        self.init(uncheckedID: id, uncheckedFlags: flags, questions: questions, records: records)
    }


    public var isResponse: Bool { flags & 0x8000 != 0 }
    public var isQuery: Bool { !isResponse }
    public var opcode: UInt8 { UInt8((flags & 0x7800) >> 11) }
    public var isTruncated: Bool { flags & 0x0200 != 0 }
    public var recursionDesired: Bool { flags & 0x0100 != 0 }
    public var recursionAvailable: Bool { flags & 0x0080 != 0 }
    public var responseCode: DNSResponseCode? { DNSResponseCode(rawValue: UInt8(flags & 0x000f)) }
    public var question: DNSQuestion? { questions.first }


    public static func parse(_ data: Data) throws -> DNSPacket { try parse([UInt8](data)) }

    public static func parse(_ bytes: [UInt8]) throws -> DNSPacket {
        let read = try DNSWire.read(bytes)
        return DNSPacket(uncheckedID: read.id, uncheckedFlags: read.flags, questions: read.questions, records: read.records)
    }


    public func bytes() -> [UInt8] {
        guard let bytes = try? DNSWire.write(id: id, flags: flags, questions: questions, records: records) else {
            preconditionFailure("unvalidated DNS name \(questions.map(\.name))")
        }
        return bytes
    }
}


public enum DNSResponseBuilder {
    public static let defaultTTL: UInt32 = 60

    public static func nxdomain(to query: DNSPacket) throws -> DNSPacket { try echo(query, code: .notExistent, records: []) }

    public static func refused(to query: DNSPacket) throws -> DNSPacket { try echo(query, code: .refused, records: []) }

    public static func noData(to query: DNSPacket) throws -> DNSPacket { try echo(query, code: .noError, records: []) }

    public static func answer(to query: DNSPacket, addresses: [IPAddress], ttl: UInt32 = defaultTTL) throws -> DNSPacket {
        let records = addresses.map { address in
            DNSResourceRecord(name: query.question?.nameToWrite ?? "",
                              type: address.isIPv4 ? .a : .aaaa,
                              ttl: ttl, data: address.bytes)
        }
        return try echo(query, code: .noError, records: records)
    }

    public static func response(for decision: DNSFirewallDecision, to query: DNSPacket) throws -> DNSPacket? {
        switch decision {
        case .forward:
            return nil
        case .blocked(_, let action):
            switch action {
            case .nxdomain: return try nxdomain(to: query)
            case .noData: return try noData(to: query)
            case .sinkhole(let addresses):
                let asked = matchingFamily(addresses, for: query.question?.type)
                return asked.isEmpty ? try noData(to: query) : try answer(to: query, addresses: asked)
            }
        case .overridden(let addresses):
            let asked = matchingFamily(addresses, for: query.question?.type)
            return asked.isEmpty ? try noData(to: query) : try answer(to: query, addresses: asked)
        }
    }

    private static func matchingFamily(_ list: [IPAddress], for type: DNSRecordType?) -> [IPAddress] {
        switch type {
        case .a: list.filter(\.isIPv4)
        case .aaaa: list.filter(\.isIPv6)
        case .other, nil: []
        }
    }

    private static func echo(_ query: DNSPacket, code: DNSResponseCode, records: [DNSResourceRecord]) throws -> DNSPacket {
        return try DNSPacket(id: query.id, flags: DNSWire.replyFlags(to: query.flags, code: code), questions: query.questions, records: records)
    }
}


public enum DNSBlockAction: Sendable, Hashable {
    case nxdomain
    case sinkhole([IPAddress])
    case noData
}

public enum DNSFirewallDecision: Sendable, Hashable {
    case blocked(matched: String, action: DNSBlockAction)
    case overridden([IPAddress])
    case forward
}

public struct DNSFirewallPolicy: Sendable {
    public static let maxBlockedSuffixes = 200_000
    public static let maxOverridesPerProfile = 4_096

    private let blocked = SuffixTable()
    public var blockAction: DNSBlockAction
    public private(set) var overridesByProfile: [String: [String: [IPAddress]]]
    public private(set) var blockedTypes: Set<UInt16>
    private let listActions: [DNSBlockAction]
    private let reported = SuffixTable()
    private let reportingLists: [String]

    public struct ListSuffixes: Sendable, Hashable {
        public var list: String
        public var action: DNSBlockAction?
        public var suffixes: [String]
        public init(list: String, action: DNSBlockAction?, suffixes: [String]) { self.list = list; self.action = action; self.suffixes = suffixes }
    }

    public init(blockedSuffixes: [String] = [], blockAction: DNSBlockAction = .nxdomain,
                overridesByProfile: [String: [String: [IPAddress]]] = [:], blockedTypes: Set<UInt16> = [],
                lists: [ListSuffixes] = []) {
        self.blockedTypes = blockedTypes
        for suffix in blockedSuffixes { blocked.add(suffix, number: 0) }
        var actions: [DNSBlockAction] = []
        var reporting: [String] = []
        let capped = lists.prefix(DNSListGroup.maximumGroups)
        for group in capped.filter({ $0.action != nil }) + capped.filter({ $0.action == nil }) {
            let table: SuffixTable, number: Int
            if let action = group.action {
                if case .sinkhole(let a) = action, a.isEmpty { actions.append(.nxdomain) } else { actions.append(action) }
                (table, number) = (blocked, actions.count)
            } else {
                reporting.append(String(group.list.prefix(DNSListGroup.maximumNameLength)))
                (table, number) = (reported, reporting.count - 1)
            }
            guard let tag = UInt16(exactly: number) else { continue }
            for suffix in group.suffixes {
                guard blocked.count + reported.count < Self.maxBlockedSuffixes else { break }
                table.add(suffix, number: tag)
            }
        }
        blocked.finish()
        reported.finish()
        listActions = actions
        reportingLists = reporting
        var table: [String: [String: [IPAddress]]] = [:]
        for (profile, entries) in overridesByProfile {
            var kept: [String: [IPAddress]] = [:]
            for (name, addresses) in entries where DomainName.isValid(name) && !addresses.isEmpty {
                kept[DomainName.normalize(name)] = addresses
            }
            if !kept.isEmpty { table[profile] = kept }
        }
        if case .sinkhole(let addresses) = blockAction, addresses.isEmpty { self.blockAction = .nxdomain }
        else { self.blockAction = blockAction }
        self.overridesByProfile = table
    }

    @discardableResult
    public mutating func setOverride(name: String, addresses: [IPAddress], profile: String) -> Bool {
        let normalized = DomainName.normalize(name)
        guard DomainName.isValid(normalized) else { return false }
        var table = overridesByProfile[profile] ?? [:]
        guard !addresses.isEmpty else { table[normalized] = nil; overridesByProfile[profile] = table.isEmpty ? nil : table; return true }
        guard table[normalized] != nil || table.count < Self.maxOverridesPerProfile else { return false }
        table[normalized] = addresses
        overridesByProfile[profile] = table
        return true
    }

    public mutating func removeOverride(named name: String, profile: String) {
        guard var table = overridesByProfile[profile] else { return }
        table[DomainName.normalize(name)] = nil
        overridesByProfile[profile] = table.isEmpty ? nil : table
    }

    public func overrides(forProfile profile: String) -> [String: [IPAddress]] { overridesByProfile[profile] ?? [:] }

    public func overrideAddresses(for name: String, profile: String) -> [IPAddress]? {
        overridesByProfile[profile]?[DomainName.normalize(name)]
    }

    public func blockedSuffix(for name: String) -> String? { blocked.find(DomainName.normalize(name))?.name }

    public func isBlocked(_ name: String) -> Bool { blockedSuffix(for: name) != nil }

    public func evaluate(_ query: DNSPacket, activeProfile: String) -> DNSFirewallDecision {
        guard query.isQuery, let question = query.question else { return .forward }
        let byName = evaluate(name: question.name, activeProfile: activeProfile)
        if case .overridden = byName { return byName }
        guard blockedTypes.contains(question.type.rawValue) else { return byName }
        let type = DNSRecordType.blockable.first { $0.code == question.type.rawValue }?.name ?? question.type.description
        return .blocked(matched: "\(type) records", action: .noData)
    }

    public func evaluate(name: String, activeProfile: String) -> DNSFirewallDecision {
        let n = DomainName.normalize(name)
        if let addresses = overrideAddresses(for: n, profile: activeProfile), !addresses.isEmpty { return .overridden(addresses) }
        if let found = blocked.find(n) { return .blocked(matched: found.name, action: found.number == 0 ? blockAction : listActions[found.number - 1]) }
        return .forward
    }

    public func reported(_ name: String, activeProfile: String) -> (list: String, suffix: String)? {
        guard reported.count > 0, case .forward = evaluate(name: name, activeProfile: activeProfile) else { return nil }
        return reported.find(DomainName.normalize(name)).map { (reportingLists[$0.number], $0.name) }
    }
}


public struct DNSUpstream: Sendable, Hashable, CustomStringConvertible {
    public enum Kind: Sendable, Hashable {
        case plain(host: String, port: UInt16)
        case dot(host: String, port: UInt16)
        case doh(url: String)
        case doq(host: String, port: UInt16)
    }

    public let kind: Kind
    public let label: String?
    public let addresses: [String]
    public static let maxAddresses = 4

    public static let maxHostBytes = 253
    public static let maxURLChars = 2_048

    public init?(_ kind: Kind, label: String? = nil, addresses: [String] = []) {
        guard addresses.count <= Self.maxAddresses, Set(addresses).count == addresses.count,
              addresses.allSatisfy(Self.isServerAddress) else { return nil }
        switch kind {
        case .plain(let host, let port), .dot(let host, let port), .doq(let host, let port):
            guard port != 0, Self.isValidHost(host) else { return nil }
        case .doh(let url):
            guard url.count <= Self.maxURLChars, !url.contains(where: \.isWhitespace),
                  let components = URLComponents(string: url), components.scheme?.lowercased() == "https",
                  let host = components.host, Self.isValidHost(host) else { return nil }
        }
        self.kind = kind
        self.label = label.flatMap { $0.isEmpty ? nil : $0 }
        self.addresses = addresses
        if !addresses.isEmpty, let host, IPAddress(host) != nil { return nil }
    }

    private static func isServerAddress(_ text: String) -> Bool {
        guard let ip = IPAddress(text), !text.contains("%") else { return false }
        return !(ip.isLoopback || ip.isLinkLocal || ip.isMulticast || ip.isBroadcast || ip.bytes.allSatisfy { $0 == 0 })
    }

    public var bootstrapAddresses: [String] {
        guard let host, IPAddress(host) == nil else { return [] }
        let name = host.lowercased().hasSuffix(".") ? String(host.lowercased().dropLast()) : host.lowercased()
        return addresses.isEmpty ? DNSResolverPreset.knownAddresses[name] ?? [] : addresses
    }

    private static func isValidHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf8.count <= maxHostBytes, !host.contains(where: \.isWhitespace) else { return false }
        return IPAddress(host) != nil || DomainName.isValid(host)
    }

    public var host: String? {
        switch kind { case .plain(let host, _), .dot(let host, _), .doq(let host, _): host; case .doh: URLComponents(string: url)?.host }
    }

    public var port: UInt16? {
        switch kind { case .plain(_, let port), .dot(_, let port), .doq(_, let port): port; case .doh: nil }
    }

    public var url: String { if case .doh(let url) = kind { url } else { "" } }

    public static func parse(_ text: String) -> DNSUpstream? {
        let words = text.split(whereSeparator: \.isWhitespace).map(String.init)
        guard let first = words.first, let server = parseServer(first) else { return nil }
        let addresses = Array(words.dropFirst())
        guard !addresses.isEmpty else { return server }
        if case .plain = server.kind { return nil }
        return DNSUpstream(server.kind, label: server.label, addresses: addresses)
    }

    private static func parseServer(_ text: String) -> DNSUpstream? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains(where: \.isWhitespace) else { return nil }
        if trimmed.lowercased().hasPrefix("https://") { return DNSUpstream(.doh(url: trimmed)) }
        if trimmed.lowercased().hasPrefix("http://") { return nil }
        if trimmed.lowercased().hasPrefix("quic://") { return parseQUIC(String(trimmed.dropFirst("quic://".count))) }
        let parts = trimmed.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2, let host = parts.first.map(String.init), !host.isEmpty else { return nil }
        var port: UInt16 = 53
        if parts.count == 2 {
            guard let parsed = UInt16(parts[1]), parsed != 0 else { return nil }
            port = parsed
        }
        return DNSUpstream(port == 853 ? .dot(host: host, port: port) : .plain(host: host, port: port))
    }

    private static func parseQUIC(_ rest: String) -> DNSUpstream? {
        let parts = rest.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2, let host = parts.first.map(String.init), !host.isEmpty else { return nil }
        var port: UInt16 = 853
        if parts.count == 2 {
            guard let parsed = UInt16(parts[1]), parsed != 0 else { return nil }
            port = parsed
        }
        return DNSUpstream(.doq(host: host, port: port))
    }

    private static func checked(_ kind: Kind, label: String) -> DNSUpstream {
        guard let value = DNSUpstream(kind, label: label) else {
            preconditionFailure("hard-coded upstream preset no longer validates: \(kind)")
        }
        return value
    }

    public static let cloudflare = checked(.doh(url: "https://1.1.1.1/dns-query"), label: "Cloudflare")
    public static let cloudflareFamily = checked(.doh(url: "https://family.cloudflare-dns.com/dns-query"), label: "Cloudflare Family")
    public static let quad9 = checked(.doh(url: "https://dns.quad9.net/dns-query"), label: "Quad9")
    public static let google = checked(.doh(url: "https://dns.google/dns-query"), label: "Google")

    public var description: String {
        let named: String
        switch kind {
        case .plain(let host, let port): named = port == 53 ? "UDP \(host)" : "UDP \(host):\(port)"
        case .dot(let host, let port): named = port == 853 ? "DoT \(host)" : "DoT \(host):\(port)"
        case .doq(let host, let port): named = port == 853 ? "DoQ \(host)" : "DoQ \(host):\(port)"
        case .doh: named = "DoH \(url)"
        }
        let reached = addresses.isEmpty ? named : "\(named) at \(addresses.joined(separator: ", "))"
        return label.map { "\($0) (\(reached))" } ?? reached
    }
}

public struct DNSUpstreamSet: Sendable, Hashable {
    public static let maximumUpstreams = 4

    public private(set) var upstreams: [DNSUpstream]

    public init?(_ upstreams: [DNSUpstream]) {
        guard !upstreams.isEmpty, upstreams.count <= Self.maximumUpstreams else { return nil }
        var seen = Set<DNSUpstream>()
        var kept: [DNSUpstream] = []
        for upstream in upstreams where seen.insert(upstream).inserted { kept.append(upstream) }
        guard kept.count == upstreams.count else { return nil }
        self.upstreams = kept
    }

    public static func parse(_ text: String) -> (set: DNSUpstreamSet?, accepted: [String], rejected: [String]) {
        var accepted: [String] = [], rejected: [String] = [], parsed: [DNSUpstream] = []
        for raw in text.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if let upstream = DNSUpstream.parse(line) { parsed.append(upstream); accepted.append(line) }
            else { rejected.append(line) }
        }
        return (DNSUpstreamSet(parsed), accepted, rejected)
    }

    public var primary: DNSUpstream? { upstreams.first }

    public func next(after failed: DNSUpstream?) -> DNSUpstream? {
        guard !upstreams.isEmpty else { return nil }
        guard let failed, let index = upstreams.firstIndex(of: failed) else { return upstreams.first }
        return upstreams[(index + 1) % upstreams.count]
    }

    public var description: String { upstreams.map(\.description).joined(separator: " → ") }
}
