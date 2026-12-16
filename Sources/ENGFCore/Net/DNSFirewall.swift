import Foundation



public enum DNSWire {
    public static let maxMessageBytes = 64 * 1024
    public static let headerBytes = 12
    public static let maxNameBytes = 255
    public static let maxLabelBytes = 63
    public static let maxNameLabels = 127
    public static let maxPointerJumps = 16

    static func u16(_ bytes: [UInt8], _ at: Int) -> UInt16 { UInt16(bytes[at]) << 8 | UInt16(bytes[at + 1]) }

    static func u32(_ bytes: [UInt8], _ at: Int) -> UInt32 {
        UInt32(bytes[at]) << 24 | UInt32(bytes[at + 1]) << 16 | UInt32(bytes[at + 2]) << 8 | UInt32(bytes[at + 3])
    }

    static func put16(_ value: UInt16, into out: inout [UInt8]) {
        out.append(UInt8(truncatingIfNeeded: value >> 8)); out.append(UInt8(truncatingIfNeeded: value))
    }

    static func put32(_ value: UInt32, into out: inout [UInt8]) {
        out.append(UInt8(truncatingIfNeeded: value >> 24)); out.append(UInt8(truncatingIfNeeded: value >> 16))
        out.append(UInt8(truncatingIfNeeded: value >> 8)); out.append(UInt8(truncatingIfNeeded: value))
    }

    public static let maxNameTextBytes = 253

    static func validate(name: String) throws {
        guard name.utf8.count <= maxNameTextBytes else { throw DNSPacketError.nameTooLong(seen: name.utf8.count) }
        guard !name.isEmpty else { return }
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count <= maxNameLabels else { throw DNSPacketError.tooManyLabels(seen: labels.count) }
        var wireBytes = 1
        for label in labels {
            let size = label.utf8.count
            guard size > 0 else { throw DNSPacketError.emptyLabel }
            guard size <= maxLabelBytes else { throw DNSPacketError.labelTooLong(seen: size) }
            wireBytes += size + 1
        }
        guard wireBytes <= maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
    }
}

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
        for question in questions {
            try DNSWire.validate(name: question.name)
            try DNSWire.validate(name: question.nameToWrite)
        }
        for record in records {
            try DNSWire.validate(name: record.name)
            guard record.data.count <= 0xffff else { throw DNSPacketError.recordTooLarge(seen: record.data.count) }
        }
        let built = DNSPacket(uncheckedID: id, uncheckedFlags: flags, questions: questions, records: records)
        let size = built.bytes().count
        guard size <= DNSWire.maxMessageBytes else { throw DNSPacketError.oversized(seen: size) }
        self = built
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
        guard bytes.count <= DNSWire.maxMessageBytes else { throw DNSPacketError.oversized(seen: bytes.count) }
        guard bytes.count >= DNSWire.headerBytes else { throw DNSPacketError.tooShort(seen: bytes.count) }
        let id = DNSWire.u16(bytes, 0), flags = DNSWire.u16(bytes, 2)
        let questionCount = Int(DNSWire.u16(bytes, 4)), answerCount = Int(DNSWire.u16(bytes, 6))
        let unmodelledCount = Int(DNSWire.u16(bytes, 8)) + Int(DNSWire.u16(bytes, 10))
        guard questionCount > 0 || flags & 0x8000 != 0 else { throw DNSPacketError.noQuestion }

        var offset = DNSWire.headerBytes
        var questions: [DNSQuestion] = []
        for _ in 0..<questionCount {
            let (name, wireName) = try readNameKeepingCase(bytes, &offset)
            guard offset + 4 <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: 4) }
            let type = DNSRecordType(rawValue: DNSWire.u16(bytes, offset))
            let classCode = DNSClass(rawValue: DNSWire.u16(bytes, offset + 2))
            offset += 4
            var question = DNSQuestion(name: name, type: type, classCode: classCode)
            question.wireName = wireName
            questions.append(question)
        }

        var records: [DNSResourceRecord] = []
        for _ in 0..<answerCount {
            let name = try readName(bytes, &offset)
            guard offset + 10 <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: 10) }
            let type = DNSRecordType(rawValue: DNSWire.u16(bytes, offset))
            let classCode = DNSClass(rawValue: DNSWire.u16(bytes, offset + 2))
            let ttl = DNSWire.u32(bytes, offset + 4)
            let dataLength = Int(DNSWire.u16(bytes, offset + 8))
            offset += 10
            guard offset + dataLength <= bytes.count else { throw DNSPacketError.truncated(at: offset, needs: dataLength) }
            records.append(DNSResourceRecord(name: name, type: type, classCode: classCode, ttl: ttl,
                                             data: Array(bytes[offset..<offset + dataLength])))
            offset += dataLength
        }

        guard unmodelledCount > 0 || offset == bytes.count else { throw DNSPacketError.trailingBytes(seen: bytes.count - offset) }
        return DNSPacket(uncheckedID: id, uncheckedFlags: flags, questions: questions, records: records)
    }

    private static func readName(_ bytes: [UInt8], _ offset: inout Int) throws -> String {
        try readNameKeepingCase(bytes, &offset).name
    }

    private static func readNameKeepingCase(_ bytes: [UInt8], _ offset: inout Int) throws -> (name: String, wireName: String) {
        var labels: [String] = []
        var position = offset
        var resume: Int?
        var wireBytes = 0, jumps = 0
        while true {
            guard position < bytes.count else { throw DNSPacketError.truncated(at: position, needs: 1) }
            let length = Int(bytes[position])
            if length == 0 { position += 1; wireBytes += 1; break }
            if length & 0xc0 == 0xc0 {
                guard position + 1 < bytes.count else { throw DNSPacketError.truncated(at: position, needs: 2) }
                let target = (length & 0x3f) << 8 | Int(bytes[position + 1])
                guard target >= DNSWire.headerBytes, target < position else { throw DNSPacketError.pointerLoop(at: position, target: target) }
                jumps += 1
                guard jumps <= DNSWire.maxPointerJumps else { throw DNSPacketError.pointerLoop(at: position, target: target) }
                if resume == nil { resume = position + 2 }
                wireBytes += 2
                guard wireBytes <= DNSWire.maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
                position = target
                continue
            }
            guard length & 0xc0 == 0 else { throw DNSPacketError.reservedLabelOctet(bytes[position]) }
            guard length <= DNSWire.maxLabelBytes else { throw DNSPacketError.labelTooLong(seen: length) }
            guard position + 1 + length <= bytes.count else { throw DNSPacketError.truncated(at: position, needs: 1 + length) }
            let label = bytes[(position + 1)..<(position + 1 + length)]
            guard !label.contains(0x2e) else { throw DNSPacketError.embeddedDot }
            labels.append(String(decoding: label, as: UTF8.self))
            guard labels.count <= DNSWire.maxNameLabels else { throw DNSPacketError.tooManyLabels(seen: labels.count) }
            wireBytes += 1 + length
            guard wireBytes <= DNSWire.maxNameBytes else { throw DNSPacketError.nameTooLong(seen: wireBytes) }
            position += 1 + length
        }
        offset = resume ?? position
        let raw = labels.joined(separator: ".")
        let name = DomainName.normalize(raw)
        try DNSWire.validate(name: name)
        let wireName = (try? DNSWire.validate(name: raw)) != nil ? raw : name
        return (name, wireName)
    }


    public func bytes() -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(questions.count * 24 + records.count * 40 + DNSWire.headerBytes)
        DNSWire.put16(id, into: &out); DNSWire.put16(flags, into: &out)
        DNSWire.put16(UInt16(truncatingIfNeeded: questions.count), into: &out)
        DNSWire.put16(UInt16(truncatingIfNeeded: records.count), into: &out)
        DNSWire.put16(0, into: &out); DNSWire.put16(0, into: &out)
        for question in questions {
            writeName(question.nameToWrite, into: &out)
            DNSWire.put16(question.type.rawValue, into: &out); DNSWire.put16(question.classCode.rawValue, into: &out)
        }
        for record in records {
            writeName(record.name, into: &out)
            DNSWire.put16(record.type.rawValue, into: &out); DNSWire.put16(record.classCode.rawValue, into: &out)
            DNSWire.put32(record.ttl, into: &out)
            DNSWire.put16(UInt16(truncatingIfNeeded: record.data.count), into: &out)
            out.append(contentsOf: record.data)
        }
        return out
    }

    private func writeName(_ name: String, into out: inout [UInt8]) {
        guard !name.isEmpty else { out.append(0); return }
        for label in name.split(separator: ".", omittingEmptySubsequences: false) {
            let raw = [UInt8](label.utf8)
            precondition(raw.count > 0 && raw.count <= DNSWire.maxLabelBytes, "unvalidated DNS name \(name)")
            out.append(UInt8(raw.count)); out.append(contentsOf: raw)
        }
        out.append(0)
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
        var flags = query.flags & 0x7800
        flags |= 0x8000
        if query.recursionDesired { flags |= 0x0100 | 0x0080 }
        flags |= UInt16(code.rawValue)
        return try DNSPacket(id: query.id, flags: flags, questions: query.questions, records: records)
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

    public private(set) var blockedSuffixes: Set<String>
    public var blockAction: DNSBlockAction
    public private(set) var overridesByProfile: [String: [String: [IPAddress]]]
    public private(set) var blockedTypes: Set<UInt16>
    public private(set) var listActions: [String: DNSBlockAction]
    public private(set) var reportedSuffixes: [String: String]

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
        var suffixes = Set<String>()
        for suffix in blockedSuffixes where Self.isValidBlocked(suffix) { suffixes.insert(DomainName.normalize(suffix)) }
        var actions: [String: DNSBlockAction] = [:]
        var reported: [String: String] = [:]
        let capped = lists.prefix(DNSListGroup.maximumGroups)
        for group in capped.filter({ $0.action != nil }) + capped.filter({ $0.action == nil }) {
            let name = String(group.list.prefix(DNSListGroup.maximumNameLength))
            let action: DNSBlockAction? = if case .sinkhole(let a) = group.action, a.isEmpty { .nxdomain } else { group.action }
            for suffix in group.suffixes where Self.isValidBlocked(suffix) {
                guard suffixes.count + reported.count < Self.maxBlockedSuffixes else { break }
                let normalized = DomainName.normalize(suffix)
                if let action {
                    guard !suffixes.contains(normalized) else { continue }
                    suffixes.insert(normalized)
                    actions[normalized] = action
                } else if reported[normalized] == nil {
                    reported[normalized] = name
                }
            }
        }
        self.listActions = actions
        self.reportedSuffixes = reported
        var table: [String: [String: [IPAddress]]] = [:]
        for (profile, entries) in overridesByProfile {
            var kept: [String: [IPAddress]] = [:]
            for (name, addresses) in entries where DomainName.isValid(name) && !addresses.isEmpty {
                kept[DomainName.normalize(name)] = addresses
            }
            if !kept.isEmpty { table[profile] = kept }
        }
        self.blockedSuffixes = suffixes
        if case .sinkhole(let addresses) = blockAction, addresses.isEmpty { self.blockAction = .nxdomain }
        else { self.blockAction = blockAction }
        self.overridesByProfile = table
    }

    private static func isValidBlocked(_ domain: String) -> Bool {
        let d = DomainName.normalize(domain)
        return d.contains(".") && DomainName.isValid(d)
    }

    @discardableResult
    public mutating func block(_ domain: String) -> Bool {
        guard Self.isValidBlocked(domain) else { return false }
        guard blockedSuffixes.count < Self.maxBlockedSuffixes else { return false }
        blockedSuffixes.insert(DomainName.normalize(domain))
        return true
    }

    public mutating func unblock(_ domain: String) {
        let normalized = DomainName.normalize(domain)
        blockedSuffixes.remove(normalized)
        listActions[normalized] = nil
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

    public func blockedSuffix(for name: String) -> String? {
        let n = DomainName.normalize(name)
        guard !n.isEmpty, !blockedSuffixes.isEmpty else { return nil }
        let labels = n.split(separator: ".", omittingEmptySubsequences: false)
        var start = 0
        while start < labels.count {
            let candidate = labels[start...].joined(separator: ".")
            if blockedSuffixes.contains(candidate) { return candidate }
            start += 1
        }
        return nil
    }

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
        if let matched = blockedSuffix(for: n) { return .blocked(matched: matched, action: listActions[matched] ?? blockAction) }
        return .forward
    }

    public func reported(_ name: String, activeProfile: String) -> (list: String, suffix: String)? {
        guard !reportedSuffixes.isEmpty, case .forward = evaluate(name: name, activeProfile: activeProfile) else { return nil }
        var labels = DomainName.normalize(name).split(separator: ".", omittingEmptySubsequences: false)
        while !labels.isEmpty {
            let candidate = labels.joined(separator: ".")
            if let list = reportedSuffixes[candidate] { return (list, candidate) }
            labels.removeFirst()
        }
        return nil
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
