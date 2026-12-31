import ENGFRust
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
        let record = type.map { Int32($0.rawValue) } ?? -1
        return list.filter { engf_dns_policy_fits(record, $0.bytes, $0.bytes.count) }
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

    private final class Storage: @unchecked Sendable {
        let policy: OpaquePointer
        init(_ policy: OpaquePointer) { self.policy = policy }
        deinit { engf_dns_policy_free(policy) }
    }

    private var storage: Storage
    public let blockAction: DNSBlockAction
    public let blockedTypes: Set<UInt16>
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
        self.init(blockedSuffixes: blockedSuffixes, blockAction: blockAction, blockedTypes: blockedTypes, lists: lists, hosts: [])
        for (profile, entries) in overridesByProfile {
            for (name, addresses) in entries where DomainName.isValid(name) { set(name, to: addresses, profile: profile, isBounded: false) }
        }
    }

    init(blockedSuffixes: [String], blockAction: DNSBlockAction, blockedTypes: Set<UInt16>, lists: [ListSuffixes], hosts: [String]) {
        if case .sinkhole(let addresses) = blockAction, addresses.isEmpty { self.blockAction = .nxdomain } else { self.blockAction = blockAction }
        self.blockedTypes = blockedTypes
        let kinds = Array(blockedTypes)
        let policy = Self.withAnswer(blockAction) { action, addresses in
            engf_dns_policy_new(action, addresses.baseAddress, addresses.count, kinds, kinds.count)
        }
        storage = Storage(policy)
        func add(_ names: [String], to list: Int32) {
            for var name in names {
                guard name.withUTF8({ engf_dns_policy_add(policy, list, $0.baseAddress, $0.count) }) else { return }
            }
        }
        add(blockedSuffixes, to: 0)
        let capped = lists.prefix(DNSListGroup.maximumGroups)
        var reporting: [String] = []
        for list in capped.filter({ $0.action != nil }) + capped.filter({ $0.action == nil }) {
            let number = Self.withAnswer(list.action) { engf_dns_policy_open(policy, $0, $1.baseAddress, $1.count) }
            guard number >= 0 else { continue }
            if list.action == nil { reporting.append(String(list.list.prefix(DNSListGroup.maximumNameLength))) }
            add(list.suffixes, to: number)
        }
        reportingLists = reporting
        engf_dns_policy_finish(policy)
        var profile = "default"
        profile.withUTF8 { profile in
            for var line in hosts { line.withUTF8 { engf_dns_policy_add_hosts(policy, profile.baseAddress, profile.count, $0.baseAddress, $0.count) } }
        }
    }

    private static func withAnswer<T>(_ action: DNSBlockAction?, _ body: (UInt8, UnsafeBufferPointer<EngfDNSAddress>) -> T) -> T {
        switch action {
        case .nxdomain: body(0, UnsafeBufferPointer(start: nil, count: 0))
        case .noData: body(1, UnsafeBufferPointer(start: nil, count: 0))
        case .sinkhole(let addresses): addresses.map(EngfDNSAddress.init).withUnsafeBufferPointer { body(2, $0) }
        case nil: body(3, UnsafeBufferPointer(start: nil, count: 0))
        }
    }

    @discardableResult
    public mutating func setOverride(name: String, addresses: [IPAddress], profile: String) -> Bool {
        set(name, to: addresses, profile: profile, isBounded: true)
    }

    public mutating func removeOverride(named name: String, profile: String) {
        set(name, to: [], profile: profile, isBounded: true)
    }

    @discardableResult
    private mutating func set(_ name: String, to addresses: [IPAddress], profile: String, isBounded: Bool) -> Bool {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(engf_dns_policy_copy(storage.policy)) }
        let addresses = addresses.map(EngfDNSAddress.init)
        return Self.withTexts(profile, name) { profile, name in
            engf_dns_policy_set(storage.policy, profile.baseAddress, profile.count, name.baseAddress, name.count, addresses, addresses.count, isBounded)
        }
    }

    private static func withTexts<T>(_ one: String, _ other: String, _ body: (UnsafeBufferPointer<UInt8>, UnsafeBufferPointer<UInt8>) -> T) -> T {
        var one = one, other = other
        return one.withUTF8 { one in other.withUTF8 { body(one, $0) } }
    }

    public func overrides(forProfile profile: String) -> [String: [IPAddress]] {
        var profile = profile
        var block = PcapBlock(profile.withUTF8 { engf_dns_policy_overrides(storage.policy, $0.baseAddress, $0.count) })
        let entries = block.list { ($0.text(), $0.list { IPAddress(rawBytes: Array($0.raw())) }) }
        return Dictionary(uniqueKeysWithValues: entries)
    }

    public func blockedSuffix(for name: String) -> String? {
        if case .blocked(let matched, _) = evaluate(name: name, activeProfile: "") { matched } else { nil }
    }

    public func isBlocked(_ name: String) -> Bool { blockedSuffix(for: name) != nil }

    public func evaluate(_ query: DNSPacket, activeProfile: String) -> DNSFirewallDecision {
        guard query.isQuery, let question = query.question else { return .forward }
        return decide(question.name, record: question.type, profile: activeProfile)
    }

    public func evaluate(name: String, activeProfile: String) -> DNSFirewallDecision { decide(name, record: nil, profile: activeProfile) }

    private func decide(_ name: String, record: DNSRecordType?, profile: String) -> DNSFirewallDecision {
        let name = DomainName.normalize(name), number = record.map { Int32($0.rawValue) } ?? -1
        return Self.withTexts(profile, name) { profile, bytes in
            func ask(_ room: Int) -> (EngfDNSDecision, [IPAddress]) {
                withUnsafeTemporaryAllocation(of: EngfDNSAddress.self, capacity: room) { out in
                    out.initialize(repeating: EngfDNSAddress())
                    let found = engf_dns_policy_decide(storage.policy, profile.baseAddress, profile.count, bytes.baseAddress, bytes.count, number, out.baseAddress, room)
                    return (found, found.addresses > 0 && found.addresses <= room ? out.prefix(found.addresses).map(IPAddress.init) : [])
                }
            }
            var (found, addresses) = ask(4)
            if found.addresses > 4 { (found, addresses) = ask(found.addresses) }
            switch found.kind {
            case 1:
                let matched = String(decoding: bytes.suffix(found.matched), as: UTF8.self)
                let action: DNSBlockAction = switch found.action { case 0: .nxdomain; case 1: .noData; default: .sinkhole(addresses) }
                return .blocked(matched: matched, action: action)
            case 2:
                let type = DNSRecordType.blockable.first { $0.code == record?.rawValue }?.name ?? record?.description ?? ""
                return .blocked(matched: "\(type) records", action: .noData)
            case 3: return .overridden(addresses)
            default: return .forward
            }
        }
    }

    public func reported(_ name: String, activeProfile: String) -> (list: String, suffix: String)? {
        guard !reportingLists.isEmpty else { return nil }
        return Self.withTexts(activeProfile, DomainName.normalize(name)) { profile, name in
            var list: UInt16 = 0
            let matched = engf_dns_policy_reported(storage.policy, profile.baseAddress, profile.count, name.baseAddress, name.count, &list)
            return matched == 0 ? nil : (reportingLists[Int(list)], String(decoding: name.suffix(matched), as: UTF8.self))
        }
    }
}

extension EngfDNSAddress {
    init(_ address: IPAddress) {
        self.init()
        length = address.bytes.count
        withUnsafeMutableBytes(of: &bytes) { $0.copyBytes(from: address.bytes.prefix($0.count)) }
    }
}

private extension IPAddress {
    init(_ address: EngfDNSAddress) {
        self.init(rawBytes: withUnsafeBytes(of: address.bytes) { Array($0.prefix(address.length)) })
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
    public init?(_ kind: Kind, label: String? = nil, addresses: [String] = []) {
        let code: UInt8, server: String, number: UInt16
        switch kind {
        case .plain(let host, let port): (code, server, number) = (0, host, port)
        case .dot(let host, let port): (code, server, number) = (1, host, port)
        case .doq(let host, let port): (code, server, number) = (3, host, port)
        case .doh(var url):
            guard url.withUTF8({ engf_dns_server_is_url($0.baseAddress, $0.count) }), let components = URLComponents(string: url),
                  components.scheme?.lowercased() == "https", let host = components.host else { return nil }
            (code, server, number) = (2, host, 0)
        }
        var host = server, joined = addresses.joined(separator: "\n")
        let isUsable = host.withUTF8 { host in
            joined.withUTF8 { engf_dns_server_is_usable(code, host.baseAddress, host.count, number, $0.baseAddress, $0.count, addresses.count) }
        }
        guard isUsable else { return nil }
        self.kind = kind
        self.label = label.flatMap { $0.isEmpty ? nil : $0 }
        self.addresses = addresses
    }

    public var bootstrapAddresses: [String] {
        guard let host, IPAddress(host) == nil else { return [] }
        let name = host.lowercased().hasSuffix(".") ? String(host.lowercased().dropLast()) : host.lowercased()
        return addresses.isEmpty ? DNSResolverPreset.knownAddresses[name] ?? [] : addresses
    }

    public var host: String? {
        switch kind { case .plain(let host, _), .dot(let host, _), .doq(let host, _): host; case .doh: URLComponents(string: url)?.host }
    }

    public var port: UInt16? {
        switch kind { case .plain(_, let port), .dot(_, let port), .doq(_, let port): port; case .doh: nil }
    }

    public var url: String { if case .doh(let url) = kind { url } else { "" } }

    public static func parse(_ text: String) -> DNSUpstream? {
        var text = text
        guard let found = text.withUTF8({ engf_dns_server_read($0.baseAddress, $0.count) }) else { return nil }
        var block = PcapBlock(found)
        let transport = block.number(UInt8.self), port = block.number(UInt16.self), server = block.text(), addresses = block.list { $0.text() }
        let kind: Kind = switch transport {
        case 0: .plain(host: server, port: port)
        case 1: .dot(host: server, port: port)
        case 2: .doh(url: server)
        default: .doq(host: server, port: port)
        }
        return DNSUpstream(kind, addresses: addresses)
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
