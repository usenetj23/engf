import Foundation

public struct DNSAnswer: Sendable, Hashable {
    public var id: UInt16
    public var name: String
    public var addresses: [String]
}

public struct DNSQuery: Sendable, Hashable {
    public var id: UInt16
    public var name: String
}

public enum DNSMessage {
    public static func query(in data: Data) -> DNSQuery? { DNSWire.query(in: data) }

    static func query(in packet: DNSPacket) -> DNSQuery? {
        guard packet.isQuery, packet.opcode == 0, packet.questions.count == 1, let name = packet.question?.name,
              DomainName.isValid(name), DomainName.normalize(name) == name else { return nil }
        return DNSQuery(id: packet.id, name: name)
    }

    public static func answers(in data: Data) -> DNSAnswer? { DNSWire.answers(in: data) }
}

public struct HostNameCache: Sendable {
    private struct Key: Hashable { var address: String; var scope: String? }
    private struct NameKey: Hashable { var name: String; var scope: String? }
    private var entries: [Key: (name: String, at: Date)] = [:]
    private var resolved: [NameKey: [String: Date]] = [:]
    public let capacity: Int
    public let lifetime: TimeInterval
    private static let mostUnchecked = 64

    public init(capacity: Int = 8192, lifetime: TimeInterval = 2 * 3600) {
        self.capacity = max(16, capacity); self.lifetime = lifetime
    }

    public var count: Int { entries.count }

    public mutating func record(name: String, addresses: [String], at now: Date = Date(), scope: String? = nil) {
        for address in addresses { entries[Key(address: address, scope: scope)] = (name, now) }
        var known = resolved[NameKey(name: name, scope: scope)] ?? [:]
        for address in addresses { known[address] = now }
        if known.count > Self.mostUnchecked { known = known.filter { now.timeIntervalSince($0.value) < lifetime } }
        resolved[NameKey(name: name, scope: scope)] = known
        if entries.count > capacity {
            entries = entries.filter { now.timeIntervalSince($0.value.at) < lifetime }
            if entries.count > capacity {
                let cutoff = entries.values.map(\.at).sorted()[entries.count / 2]
                entries = entries.filter { $0.value.at > cutoff }
            }
        }
        if resolved.count > capacity {
            resolved = resolved.compactMapValues { list in
                let fresh = list.filter { now.timeIntervalSince($0.value) < lifetime }
                return fresh.isEmpty ? nil : fresh
            }
            if resolved.count > capacity {
                let latest = resolved.mapValues { $0.values.max() ?? .distantPast }
                let cutoff = latest.values.sorted()[resolved.count / 2]
                resolved = resolved.filter { (latest[$0.key] ?? .distantPast) > cutoff }
            }
        }
    }

    public func name(for address: String, at now: Date = Date(), scope: String? = nil) -> String? {
        let candidates = [scope.map { Key(address: address, scope: $0) }, Key(address: address, scope: nil)]
        let hits = candidates.compactMap { $0.flatMap { entries[$0] } }.filter { now.timeIntervalSince($0.at) < lifetime }
        return hits.max { $0.at < $1.at }?.name
    }

    public func addresses(of name: String, at now: Date = Date(), scope: String? = nil) -> Set<String> {
        let known = resolved[NameKey(name: DomainName.normalize(name), scope: scope)] ?? [:]
        return Set(known.filter { now.timeIntervalSince($0.value) < lifetime }.keys)
    }
}

public struct HostAttribution: Sendable, Equatable {
    public var primary: String?
    public var alternative: String??

    public init(primary: String?, alternative: String?? = nil) {
        self.primary = primary; self.alternative = alternative
    }

    public static func resolve(claimed: String?, address: String, names: HostNameCache, scope: String?, at now: Date) -> HostAttribution {
        let systemName = names.name(for: address, at: now, scope: nil)
        let claim = claimed.map(DomainName.normalize).flatMap { $0.isEmpty ? nil : $0 }
        guard let candidate = claim ?? names.name(for: address, at: now, scope: scope) else { return HostAttribution(primary: nil) }
        let backed = names.addresses(of: candidate, at: now, scope: nil)
        if backed.contains(address) || candidate == systemName { return HostAttribution(primary: candidate) }
        let contradicted = claim != nil && !backed.isEmpty
        guard contradicted || systemName != nil else { return HostAttribution(primary: candidate) }
        return HostAttribution(primary: candidate, alternative: .some(systemName))
    }
}
