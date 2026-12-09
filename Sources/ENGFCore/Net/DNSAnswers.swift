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
    public static func query(in data: Data) -> DNSQuery? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let flags = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        guard flags & 0x8000 == 0, flags & 0x7800 == 0 else { return nil }
        guard (Int(bytes[4]) << 8 | Int(bytes[5])) == 1 else { return nil }
        var offset = 12
        guard let name = readName(bytes, &offset), DomainName.isValid(name) else { return nil }
        return DNSQuery(id: UInt16(bytes[0]) << 8 | UInt16(bytes[1]), name: DomainName.normalize(name))
    }

    public static func answers(in data: Data) -> DNSAnswer? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let flags = UInt16(bytes[2]) << 8 | UInt16(bytes[3])
        guard flags & 0x8000 != 0, flags & 0x7800 == 0, flags & 0x0200 == 0, flags & 0x000f == 0 else { return nil }
        let questions = Int(bytes[4]) << 8 | Int(bytes[5]), answerCount = Int(bytes[6]) << 8 | Int(bytes[7])
        guard questions == 1, answerCount > 0 else { return nil }

        var offset = 12
        guard let name = readName(bytes, &offset), !name.isEmpty, offset + 4 <= bytes.count else { return nil }
        offset += 4

        var addresses: [String] = []
        for _ in 0..<answerCount {
            guard skipName(bytes, &offset), offset + 10 <= bytes.count else { break }
            let type = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
            let recordClass = Int(bytes[offset + 2]) << 8 | Int(bytes[offset + 3])
            let length = Int(bytes[offset + 8]) << 8 | Int(bytes[offset + 9])
            offset += 10
            guard offset + length <= bytes.count else { break }
            if recordClass == 1, let address = address(type: type, bytes[offset..<offset + length]) { addresses.append(address) }
            offset += length
        }
        guard !addresses.isEmpty, DomainName.isValid(name) else { return nil }
        return DNSAnswer(id: UInt16(bytes[0]) << 8 | UInt16(bytes[1]), name: DomainName.normalize(name), addresses: addresses)
    }

    private static func address(type: Int, _ data: ArraySlice<UInt8>) -> String? {
        switch (type, data.count) {
        case (1, 4):
            return IPAddress(data.map(String.init).joined(separator: "."))?.description
        case (28, 16):
            let groups = stride(from: data.startIndex, to: data.endIndex, by: 2).map { String(UInt16(data[$0]) << 8 | UInt16(data[$0 + 1]), radix: 16) }
            return IPAddress(groups.joined(separator: ":"))?.description
        default:
            return nil
        }
    }

    private static func readName(_ bytes: [UInt8], _ offset: inout Int) -> String? {
        var labels: [String] = []
        var position = offset
        var end: Int?
        var jumps = 0
        while true {
            guard position < bytes.count else { return nil }
            let length = Int(bytes[position])
            if length == 0 { position += 1; break }
            if length & 0xc0 == 0xc0 {
                guard position + 1 < bytes.count, jumps < 16 else { return nil }
                if end == nil { end = position + 2 }
                position = (length & 0x3f) << 8 | Int(bytes[position + 1])
                jumps += 1
                continue
            }
            guard length & 0xc0 == 0, position + 1 + length <= bytes.count else { return nil }
            labels.append(String(decoding: bytes[position + 1..<position + 1 + length], as: UTF8.self))
            position += 1 + length
            guard labels.count <= 127 else { return nil }
        }
        offset = end ?? position
        return labels.joined(separator: ".")
    }

    private static func skipName(_ bytes: [UInt8], _ offset: inout Int) -> Bool {
        while offset < bytes.count {
            let length = Int(bytes[offset])
            if length == 0 { offset += 1; return true }
            if length & 0xc0 == 0xc0 { offset += 2; return offset <= bytes.count }
            guard length & 0xc0 == 0 else { return false }
            offset += 1 + length
        }
        return false
    }
}

public struct HostNameCache: Sendable {
    private struct Key: Hashable { var address: String; var scope: String? }
    private struct NameKey: Hashable { var name: String; var scope: String? }
    private var entries: [Key: (name: String, at: Date)] = [:]
    private var resolved: [NameKey: [String: Date]] = [:]
    public let capacity: Int
    public let lifetime: TimeInterval

    public init(capacity: Int = 8192, lifetime: TimeInterval = 2 * 3600) {
        self.capacity = max(16, capacity); self.lifetime = lifetime
    }

    public var count: Int { entries.count }

    public mutating func record(name: String, addresses: [String], at now: Date = Date(), scope: String? = nil) {
        for address in addresses { entries[Key(address: address, scope: scope)] = (name, now) }
        var known = resolved[NameKey(name: name, scope: scope)] ?? [:]
        for address in addresses { known[address] = now }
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
