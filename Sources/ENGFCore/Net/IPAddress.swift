import Foundation

public struct IPAddress: Sendable, Hashable, CustomStringConvertible {
    public let bytes: [UInt8]

    init(rawBytes: [UInt8]) {
        bytes = rawBytes
    }

    public var isIPv4: Bool { bytes.count == 4 }
    public var isIPv6: Bool { bytes.count == 16 }
    public var bitWidth: Int { bytes.count * 8 }

    public init?(_ string: String) {
        let trimmed = string.trimmingCharacters(in: .whitespaces)
        var v4 = in_addr()
        if inet_pton(AF_INET, trimmed, &v4) == 1 {
            self.bytes = withUnsafeBytes(of: &v4) { Array($0) }
            return
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, trimmed, &v6) == 1 {
            let raw = withUnsafeBytes(of: &v6) { Array($0) }
            if raw[0..<10].allSatisfy({ $0 == 0 }) && raw[10] == 0xff && raw[11] == 0xff {
                self.bytes = Array(raw[12..<16])
            } else {
                self.bytes = raw
            }
            return
        }
        return nil
    }

    public var description: String {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if isIPv4 {
            var addr = in_addr()
            withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: bytes) }
            inet_ntop(AF_INET, &addr, &buffer, socklen_t(buffer.count))
        } else {
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: bytes) }
            inet_ntop(AF_INET6, &addr, &buffer, socklen_t(buffer.count))
        }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    public var isLocal: Bool {
        if isIPv4 {
            let b = bytes
            return b[0] == 10 || b[0] == 127 || (b[0] == 172 && (16...31).contains(b[1]))
                || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
        }
        return bytes == [UInt8](repeating: 0, count: 15) + [1]
            || (bytes[0] & 0xfe) == 0xfc || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)
    }

    public var isLinkLocal: Bool {
        isIPv4 ? bytes[0] == 169 && bytes[1] == 254 : bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80
    }

    public var isLoopback: Bool { isIPv4 ? bytes[0] == 127 : bytes == [UInt8](repeating: 0, count: 15) + [1] }

    public var isMulticast: Bool { isIPv4 ? (bytes[0] & 0xf0) == 0xe0 : bytes[0] == 0xff }

    public var isBroadcast: Bool { bytes == [255, 255, 255, 255] }

    public var isLocalNetwork: Bool { isLocal || isMulticast || isBroadcast }
}

public struct CIDR: Sendable, Hashable, CustomStringConvertible {
    public let network: IPAddress
    public let prefixLength: Int

    public init?(_ string: String) {
        let parts = string.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2, let address = IPAddress(String(parts[0])) else { return nil }
        var prefix = address.bitWidth
        if parts.count == 2 {
            guard let p = Int(parts[1]), (0...address.bitWidth).contains(p) else { return nil }
            prefix = p
        }
        self.network = IPAddress(rawBytes: Self.mask(address.bytes, prefixLength: prefix))
        self.prefixLength = prefix
    }

    private static func mask(_ bytes: [UInt8], prefixLength: Int) -> [UInt8] {
        bytes.enumerated().map { index, byte in
            let bits = min(max(prefixLength - index * 8, 0), 8)
            return byte & UInt8(truncatingIfNeeded: 0xff << (8 - bits))
        }
    }

    public static let shortestLocalPrefixV4 = 8
    public static let shortestLocalPrefixV6 = 16

    public var isAcceptableLocalRange: Bool {
        prefixLength >= (network.bitWidth == 32 ? Self.shortestLocalPrefixV4 : Self.shortestLocalPrefixV6)
    }

    public var isSingleAddress: Bool { prefixLength == network.bitWidth }

    public func contains(_ address: IPAddress) -> Bool {
        guard address.bytes.count == network.bytes.count else { return false }
        let fullBytes = prefixLength / 8
        for i in 0..<fullBytes where address.bytes[i] != network.bytes[i] { return false }
        let remaining = prefixLength % 8
        if remaining > 0 {
            let mask = UInt8(truncatingIfNeeded: 0xff << (8 - remaining))
            if (address.bytes[fullBytes] & mask) != (network.bytes[fullBytes] & mask) { return false }
        }
        return true
    }

    public func covers(_ other: CIDR) -> Bool {
        other.network.bytes.count == network.bytes.count && prefixLength <= other.prefixLength && contains(other.network)
    }

    public var description: String { isSingleAddress ? network.description : "\(network)/\(prefixLength)" }
}

public enum DomainName {
    public static func normalize(_ host: String) -> String {
        var h = host.trimmingCharacters(in: .whitespaces).lowercased()
        if h.hasSuffix(".") { h.removeLast() }
        return h
    }

    public static func matches(host: String, domain: String) -> Bool {
        let h = normalize(host), d = normalize(domain)
        guard !d.isEmpty else { return false }
        return h == d || h.hasSuffix("." + d)
    }

    public static func labelCount(_ domain: String) -> Int {
        normalize(domain).split(separator: ".").count
    }

    private static let twoLabelSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp",
        "com.br", "com.cn", "com.hk", "com.sg", "com.tw", "co.in", "co.kr", "co.za", "com.mx", "com.vn",
    ]

    private static let countrySecondLevels: Set<String> = [
        "co", "com", "net", "org", "gov", "edu", "ac", "mil", "or", "ne", "go", "gob", "nom", "sch", "info", "biz", "web", "int", "ltd", "plc", "me",
    ]

    private static let sharedSuffixes: Set<String> = [
        "github.io", "githubusercontent.com", "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com",
        "appspot.com", "run.app", "cloudfunctions.net", "netlify.app", "vercel.app", "herokuapp.com", "onrender.com", "fly.dev",
        "amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "awsapprunner.com", "azurewebsites.net", "azureedge.net",
        "windows.net", "cloudapp.net", "azure.com", "trafficmanager.net", "digitaloceanspaces.com", "ondigitalocean.app",
        "backblazeb2.com", "wasabisys.com", "blogspot.com", "wordpress.com", "tumblr.com", "wixsite.com", "weebly.com",
        "myshopify.com", "glitch.me", "repl.co", "replit.dev", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com",
        "duckdns.org", "dyndns.org", "no-ip.org", "ddns.net", "hopto.org", "akamaihd.net", "akamaized.net", "fastly.net",
        "edgesuite.net", "edgekey.net", "b-cdn.net", "supabase.co", "translate.goog", "googleusercontent.com",
    ]

    public static func baseDomain(of host: String) -> String {
        let h = normalize(host)
        if IPAddress(h) != nil { return h }
        let approximate = approximateBaseDomain(of: h)
        guard let listed = listedBaseDomain(of: h), listed.utf8.count > approximate.utf8.count else { return approximate }
        return listed
    }

    static func approximateBaseDomain(of h: String) -> String {
        let labels = h.split(separator: ".").map(String.init)
        guard labels.count > 2 else { return h }
        for n in stride(from: min(labels.count, 3), through: 2, by: -1) where sharedSuffixes.contains(labels.suffix(n).joined(separator: ".")) {
            return labels.count > n + 1 ? h : labels.suffix(min(labels.count, n + 1)).joined(separator: ".")
        }
        let lastTwo = labels.suffix(2).joined(separator: ".")
        let countrySuffix = labels[labels.count - 1].count == 2 && countrySecondLevels.contains(labels[labels.count - 2])
        let take = twoLabelSuffixes.contains(lastTwo) || countrySuffix ? 3 : 2
        return labels.suffix(take).joined(separator: ".")
    }

    public static func isValid(_ name: String) -> Bool {
        let n = normalize(name)
        guard !n.isEmpty, n.count <= 253 else { return false }
        return n.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            !label.isEmpty && label.count <= 63 && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.unicodeScalars.allSatisfy { $0.isASCII && (CharacterSet.alphanumerics.contains($0) || $0 == "-" || $0 == "_") }
        }
    }
}

extension IPAddress: Codable {
    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let a = IPAddress(s) else { throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Invalid IP address \(s)")) }
        self = a
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}

extension CIDR: Codable {
    public init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let r = CIDR(s) else { throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Invalid CIDR \(s)")) }
        self = r
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(description)
    }
}
