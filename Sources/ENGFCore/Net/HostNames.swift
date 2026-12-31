import ENGFRust
import Foundation

public struct HostNameCache: Sendable {
    private final class Storage: @unchecked Sendable {
        let names: OpaquePointer
        init(_ names: OpaquePointer) { self.names = names }
        deinit { engf_seen_names_free(names) }
    }

    private var storage: Storage
    public let capacity: Int
    public let lifetime: TimeInterval

    public init(capacity: Int = 8192, lifetime: TimeInterval = 2 * 3600) {
        self.capacity = max(16, capacity)
        self.lifetime = lifetime
        storage = Storage(engf_seen_names_new(self.capacity, lifetime))
    }

    public var count: Int { engf_seen_names_count(storage.names) }

    public mutating func record(name: String, addresses: [String], at now: Date = Date(), scope: String? = nil) {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(engf_seen_names_copy(storage.names)) }
        let lengths = addresses.map(\.utf8.count)
        var joined = Array(addresses.joined().utf8), name = name
        Self.withScope(scope) { scope, scopeLength, hasScope in
            name.withUTF8 { name in
                engf_seen_names_record(storage.names, name.baseAddress, name.count, &joined, joined.count, lengths, lengths.count,
                                       scope, scopeLength, hasScope, now.timeIntervalSinceReferenceDate)
            }
        }
    }

    public mutating func record(aliases: [String], of name: String, at now: Date = Date(), scope: String? = nil) {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(engf_seen_names_copy(storage.names)) }
        var name = name, joined = aliases.joined(separator: "\n")
        Self.withScope(scope) { scope, scopeLength, hasScope in
            name.withUTF8 { name in
                joined.withUTF8 { joined in
                    engf_seen_names_record_aliases(storage.names, name.baseAddress, name.count, joined.baseAddress, joined.count,
                                                   scope, scopeLength, hasScope, now.timeIntervalSinceReferenceDate)
                }
            }
        }
    }

    public mutating func forgetAliases() {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(engf_seen_names_copy(storage.names)) }
        engf_seen_names_forget_aliases(storage.names)
    }

    public func aliases(of name: String, at now: Date = Date(), scope: String? = nil) -> [String] {
        var name = DomainName.normalize(name)
        let joined = Self.withScope(scope) { scope, scopeLength, hasScope in
            name.withUTF8 { name in
                Self.text { out, room in
                    engf_seen_names_aliases(storage.names, name.baseAddress, name.count, scope, scopeLength, hasScope,
                                            now.timeIntervalSinceReferenceDate, out, room)
                }
            }
        }
        return joined?.split(separator: "\n").map(String.init) ?? []
    }

    public func name(for address: String, at now: Date = Date(), scope: String? = nil) -> String? {
        var address = address
        return Self.withScope(scope) { scope, scopeLength, hasScope in
            address.withUTF8 { address in
                Self.text { out, room in
                    engf_seen_names_name(storage.names, address.baseAddress, address.count, scope, scopeLength, hasScope,
                                         now.timeIntervalSinceReferenceDate, out, room)
                }
            }
        }
    }

    public func addresses(of name: String, at now: Date = Date(), scope: String? = nil) -> Set<String> {
        var name = DomainName.normalize(name)
        var room = 1024
        while true {
            let (length, bytes) = Self.withScope(scope) { scope, scopeLength, hasScope in
                name.withUTF8 { name in
                    var bytes = [UInt8](repeating: 0, count: room)
                    let length = engf_seen_names_addresses(storage.names, name.baseAddress, name.count, scope, scopeLength, hasScope,
                                                           now.timeIntervalSinceReferenceDate, &bytes, room)
                    return (length, bytes)
                }
            }
            guard length <= room else { room = length; continue }
            return Self.entries(bytes[..<length])
        }
    }

    private static func entries(_ bytes: ArraySlice<UInt8>) -> Set<String> {
        var found: Set<String> = [], at = bytes.startIndex
        while at + 4 <= bytes.endIndex {
            let length = bytes[at..<at + 4].reversed().reduce(0) { $0 << 8 | Int($1) }
            at += 4
            guard at + length <= bytes.endIndex else { break }
            found.insert(String(decoding: bytes[at..<at + length], as: UTF8.self))
            at += length
        }
        return found
    }

    fileprivate func attribute(claim: String?, address: String, scope: String?, at now: Date) -> HostAttribution {
        var address = address, claimText = claim ?? ""
        var room = 512
        while true {
            var out = [UInt8](repeating: 0, count: room)
            let found = Self.withScope(scope) { scope, scopeLength, hasScope in
                claimText.withUTF8 { claimBytes in
                    address.withUTF8 { address in
                        engf_seen_names_attribute(storage.names, claimBytes.baseAddress, claimBytes.count, claim != nil, address.baseAddress,
                                                  address.count, scope, scopeLength, hasScope, now.timeIntervalSinceReferenceDate, &out, room)
                    }
                }
            }
            let primaryLength = max(0, found.primary_length)
            guard primaryLength + found.alternative_length <= room else { room = primaryLength + found.alternative_length; continue }
            let primary = found.primary_length < 0 ? nil : String(decoding: out[..<primaryLength], as: UTF8.self)
            switch found.alternative {
            case 1: return HostAttribution(primary: primary, alternative: .some(nil))
            case 2:
                let alternative = String(decoding: out[primaryLength..<primaryLength + found.alternative_length], as: UTF8.self)
                return HostAttribution(primary: primary, alternative: .some(alternative))
            default: return HostAttribution(primary: primary)
            }
        }
    }

    private static func withScope<T>(_ scope: String?, _ body: (UnsafePointer<UInt8>?, Int, Bool) -> T) -> T {
        guard var scope else { return body(nil, 0, false) }
        return scope.withUTF8 { body($0.baseAddress, $0.count, true) }
    }

    private static func text(_ write: (UnsafeMutablePointer<UInt8>?, Int) -> Int) -> String? {
        var room = 256
        while true {
            var out = [UInt8](repeating: 0, count: room)
            let length = write(&out, room)
            if length < 0 { return nil }
            if length <= room { return String(decoding: out[..<length], as: UTF8.self) }
            room = length
        }
    }
}

public struct HostAttribution: Sendable, Equatable {
    public var primary: String?
    public var alternative: String??

    public init(primary: String?, alternative: String?? = nil) {
        self.primary = primary
        self.alternative = alternative
    }

    public static func resolve(claimed: String?, address: String, names: HostNameCache, scope: String?, at now: Date) -> HostAttribution {
        let claim = claimed.map(DomainName.normalize).flatMap { $0.isEmpty ? nil : $0 }
        return names.attribute(claim: claim, address: address, scope: scope, at: now)
    }
}
