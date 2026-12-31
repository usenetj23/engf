import Foundation

public struct HostGroup: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var entries: [String]
    public var kind: Kind
    public var machineID: String?
    public var ports: [String]
    public var patterns: [BytePattern]

    public enum Kind: String, Sendable, Codable, CaseIterable, Hashable {
        case group, host, network, range
        case application

        public var title: String {
            switch self {
            case .group: tr("Host Group"); case .host: tr("Host"); case .network: tr("Network"); case .range: tr("Range"); case .application: tr("Own Application")
            }
        }
        public var plural: String {
            switch self {
            case .group: tr("Host Groups"); case .host: tr("Hosts"); case .network: tr("Networks"); case .range: tr("Ranges"); case .application: tr("Own Applications")
            }
        }

        func accepts(_ entry: String) -> Bool {
            let found = HostGroup.kind(of: entry)
            switch self {
            case .group, .application: return found != nil
            case .host: return found == .address || found == .name || found == .domain
            case .network: return found == .subnet
            case .range: return found == .range
            }
        }
    }

    public init(id: UUID = UUID(), name: String, entries: [String] = [], kind: Kind = .group, machineID: String? = nil, ports: [String] = [],
                patterns: [BytePattern] = []) {
        self.id = id; self.name = name; self.entries = entries; self.kind = kind; self.machineID = machineID; self.ports = ports
        self.patterns = patterns
    }

    private enum CodingKeys: String, CodingKey { case id, name, entries, kind, machineID, ports, patterns }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        entries = try c.decode([String].self, forKey: .entries)
        kind = try c.decodeIfPresent(Kind.self, forKey: .kind) ?? .group
        machineID = try c.decodeIfPresent(String.self, forKey: .machineID)
        ports = try c.decodeIfPresent([String].self, forKey: .ports) ?? []
        patterns = try c.decodeIfPresent([BytePattern].self, forKey: .patterns) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id); try c.encode(name, forKey: .name); try c.encode(entries, forKey: .entries)
        try c.encode(kind, forKey: .kind); try c.encodeIfPresent(machineID, forKey: .machineID)
        if !ports.isEmpty { try c.encode(ports, forKey: .ports) }
        if !patterns.isEmpty { try c.encode(patterns, forKey: .patterns) }
    }

    public var portItems: [PortGroup.Item] { ports.flatMap(PortGroup.items(for:)) }

    public func allowsPort(_ port: UInt16, transport: TransportProtocol) -> Bool {
        guard kind == .application, !ports.isEmpty else { return true }
        return portItems.contains { $0.low <= port && port <= $0.high && $0.transport.matches(transport) }
    }

    public func containsAddress(_ address: IPAddress) -> Bool {
        entries.contains { entry in
            Self.matchers(for: entry).contains { if case .cidr(let c) = $0 { c.reaches(address) } else { false } }
        }
    }

    public var isWellFormed: Bool {
        switch kind {
        case .group: entries.count <= Self.maxEntries && entries.allSatisfy(Self.isValid) && patterns.isEmpty
        case .application:
            entries.count <= Self.maxEntries && entries.allSatisfy(Self.isValid)
                && ports.count <= PortGroup.maxEntries && ports.allSatisfy(PortGroup.isValid)
                && patterns.count <= BytePattern.maximumPerObject && patterns.allSatisfy { $0.problem == nil }
        default: entries.count == 1 && kind.accepts(entries[0]) && patterns.isEmpty
        }
    }

    public static let maxEntries = 5_000

    public static func matchers(for entry: String) -> [ServerMatcher] {
        let text = entry.trimmingCharacters(in: .whitespacesAndNewlines)
        if let range = CIDR(text) { return [.cidr(range)] }
        if let subnets = subnets(ofRange: text) { return subnets.map(ServerMatcher.cidr) }
        let isDomain = text.hasPrefix("*.")
        let name = DomainName.normalize(isDomain ? String(text.dropFirst(2)) : text)
        guard DomainName.isValid(name), !name.allSatisfy({ $0.isNumber || $0 == "." || $0 == "-" }) else { return [] }
        return [isDomain ? .domain(name) : .host(name)]
    }

    public enum EntryKind: String, Sendable, CaseIterable {
        case address = "Address", subnet = "Subnet", range = "Range", name = "Name", domain = "Domain"

        public var title: String {
            switch self {
            case .address: tr("Address"); case .subnet: tr("Subnet"); case .range: tr("Range"); case .name: tr("Name"); case .domain: tr("Domain")
            }
        }
    }

    public static func kind(of entry: String) -> EntryKind? {
        let text = entry.trimmingCharacters(in: .whitespacesAndNewlines)
        if let block = CIDR(text) { return block.isSingleAddress && !text.contains("/") ? .address : .subnet }
        switch matchers(for: text).first {
        case .cidr: return .range
        case .host: return .name
        case .domain: return .domain
        default: return nil
        }
    }

    public static func addressCount(of entry: String) -> Double? {
        let blocks = matchers(for: entry).compactMap { if case .cidr(let block) = $0 { block } else { nil } }
        guard !blocks.isEmpty else { return nil }
        return blocks.reduce(0) { $0 + pow(2, Double($1.network.bitWidth - $1.prefixLength)) }
    }

    public static func isValid(_ entry: String) -> Bool { !matchers(for: entry).isEmpty }

    public var matchers: [ServerMatcher] { entries.flatMap(Self.matchers(for:)) }

    static func subnets(ofRange text: String) -> [CIDR]? {
        let parts = text.split(separator: "-", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count == 2, let first = IPAddress(parts[0]) else { return nil }
        var end = IPAddress(parts[1])
        if end == nil, first.isIPv4, UInt8(parts[1]) != nil {
            end = IPAddress(first.bytes.prefix(3).map(String.init).joined(separator: ".") + "." + parts[1])
        }
        guard let last = end, first.bytes.count == last.bytes.count, !last.bytes.lexicographicallyPrecedes(first.bytes) else { return nil }
        var subnets: [CIDR] = []
        var next = first.bytes
        while true {
            var host = 0
            while host < first.bitWidth, !bit(next, host), !last.bytes.lexicographicallyPrecedes(setting(next, lowBits: host + 1)) {
                host += 1
            }
            let address = IPAddress(rawBytes: next)
            guard let subnet = CIDR("\(address.description)/\(first.bitWidth - host)") else { return nil }
            subnets.append(subnet)
            let top = setting(next, lowBits: host)
            guard top.lexicographicallyPrecedes(last.bytes), let following = incremented(top) else { return subnets }
            next = following
        }
    }

    private static func bit(_ bytes: [UInt8], _ index: Int) -> Bool {
        bytes[bytes.count - 1 - index / 8] & (1 << (index % 8)) != 0
    }

    private static func setting(_ bytes: [UInt8], lowBits: Int) -> [UInt8] {
        var result = bytes
        for index in 0..<lowBits { result[result.count - 1 - index / 8] |= 1 << (index % 8) }
        return result
    }

    private static func incremented(_ bytes: [UInt8]) -> [UInt8]? {
        var result = bytes
        for i in result.indices.reversed() {
            if result[i] == 0xff { result[i] = 0 } else { result[i] += 1; return result }
        }
        return nil
    }
}
