import ENGFRust

public struct IPAddress: Sendable, Hashable, CustomStringConvertible {
    public let bytes: [UInt8]

    init(rawBytes: [UInt8]) { bytes = rawBytes }

    public init?(_ text: String) {
        var text = text
        let bytes = withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { out -> [UInt8] in
            out.initialize(repeating: 0)
            let count = text.withUTF8 { engf_ip_read($0.baseAddress, $0.count, out.baseAddress, out.count) }
            return Array(out.prefix(count))
        }
        guard !bytes.isEmpty else { return nil }
        self.bytes = bytes
    }

    public var isIPv4: Bool { bytes.count == 4 }
    public var isIPv6: Bool { bytes.count == 16 }
    public var bitWidth: Int { bytes.count * 8 }

    public var description: String {
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 46) { out in
            out.initialize(repeating: 0)
            let length = engf_ip_write(bytes, bytes.count, out.baseAddress, out.count)
            return String(decoding: out.prefix(length), as: UTF8.self)
        }
    }

    public var behindNAT64: IPAddress? {
        guard isIPv6 else { return nil }
        let server = withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 4) { out -> [UInt8] in
            out.initialize(repeating: 0)
            return Array(out.prefix(engf_ip_behind_nat64(bytes, bytes.count, out.baseAddress, out.count)))
        }
        return server.isEmpty ? nil : IPAddress(rawBytes: server)
    }

    private var kind: UInt8 { engf_ip_kind(bytes, bytes.count) }

    public var isLocal: Bool { kind & 1 != 0 }
    public var isLinkLocal: Bool { kind & 2 != 0 }
    public var isLoopback: Bool { kind & 4 != 0 }
    public var isMulticast: Bool { kind & 8 != 0 }
    public var isBroadcast: Bool { kind & 16 != 0 }
    public var isLocalNetwork: Bool { kind & (1 | 8 | 16) != 0 }
}

public struct CIDR: Sendable, Hashable, CustomStringConvertible {
    public let network: IPAddress
    public let prefixLength: Int

    public init?(_ text: String) {
        var text = text, prefix: UInt8 = 0
        let network = withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { out -> [UInt8] in
            out.initialize(repeating: 0)
            let count = text.withUTF8 { engf_ip_range_read($0.baseAddress, $0.count, out.baseAddress, out.count, &prefix) }
            return Array(out.prefix(count))
        }
        guard !network.isEmpty else { return nil }
        self.network = IPAddress(rawBytes: network)
        prefixLength = Int(prefix)
    }

    public static let shortestLocalPrefixV4 = 8
    public static let shortestLocalPrefixV6 = 16

    public var isAcceptableLocalRange: Bool {
        prefixLength >= (network.isIPv4 ? Self.shortestLocalPrefixV4 : Self.shortestLocalPrefixV6)
    }

    public var isSingleAddress: Bool { prefixLength == network.bitWidth }

    public func contains(_ address: IPAddress) -> Bool {
        engf_ip_range_contains(network.bytes, network.bytes.count, UInt8(prefixLength), address.bytes, address.bytes.count)
    }

    public func reaches(_ address: IPAddress) -> Bool {
        contains(address) || address.behindNAT64.map(contains) ?? false
    }

    var rankedLength: Int { prefixLength >= 96 && Self.nat64?.contains(network) == true ? prefixLength - 96 : prefixLength }

    func includes(_ other: CIDR) -> Bool {
        if prefixLength <= other.prefixLength && contains(other.network) { return true }
        let length = other.prefixLength - 96
        return network.isIPv4 && length >= 16 && prefixLength <= length && other.network.behindNAT64.map(contains) ?? false
    }

    private static let nat64 = CIDR("64:ff9b::/96")

    var servedRange: CIDR {
        guard !network.isIPv4, let nat64 = Self.nat64 else { return self }
        if prefixLength <= nat64.prefixLength, contains(nat64.network) { return CIDR("0.0.0.0/0") ?? self }
        guard prefixLength > nat64.prefixLength, nat64.contains(network) else { return self }
        let server = network.bytes.suffix(4).map(String.init).joined(separator: ".")
        return CIDR("\(server)/\(prefixLength - 96)") ?? self
    }

    func isApart(from other: CIDR) -> Bool {
        let (one, other) = network.bytes.count == other.network.bytes.count ? (self, other) : (asNAT64, other.asNAT64)
        return !one.contains(other.network) && !other.contains(one.network)
    }

    private var asNAT64: CIDR {
        network.isIPv4 ? CIDR("64:ff9b::\(network)/\(prefixLength + 96)") ?? self : self
    }

    public var description: String { isSingleAddress ? "\(network)" : "\(network)/\(prefixLength)" }
}

public protocol WrittenAsText: Codable, CustomStringConvertible {
    init?(_ text: String)
}

extension WrittenAsText {
    public init(from decoder: Decoder) throws {
        let text = try decoder.singleValueContainer().decode(String.self)
        guard let value = Self(text) else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Cannot read \(Self.self) from \(text)"))
        }
        self = value
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}

extension IPAddress: WrittenAsText {}
extension CIDR: WrittenAsText {}
