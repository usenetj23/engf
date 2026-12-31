import Foundation

public struct DNSResolverPreset: Sendable, Hashable, Identifiable {
    public let name: String
    public let address: String
    public let operatorName: String
    public let jurisdiction: String
    public let website: URL
    public var id: String { address }

    public var title: String { "\(name), \(shown(jurisdiction))" }

    public static let all: [DNSResolverPreset] = [
        make("Cloudflare", "https://1.1.1.1/dns-query", "Cloudflare, Inc.", stored("United States"), "https://one.one.one.one/"),
        make("Cloudflare Family", "https://family.cloudflare-dns.com/dns-query", "Cloudflare, Inc.", stored("United States"), "https://one.one.one.one/family/"),
        make("Google", "https://dns.google/dns-query", "Google LLC", stored("United States"), "https://developers.google.com/speed/public-dns"),
        make("Quad9", "https://dns.quad9.net/dns-query", "Quad9 Foundation", stored("Switzerland"), "https://quad9.net/"),
        make("AdGuard", "https://dns.adguard-dns.com/dns-query", "AdGuard Software Limited", stored("Cyprus"), "https://adguard-dns.io/"),
        make("NextDNS", "https://dns.nextdns.io/dns-query", "NextDNS, Inc.", stored("United States"), "https://nextdns.io/"),
    ]

    public static let knownAddresses: [String: [String]] = [
        "dns.quad9.net": ["9.9.9.9", "149.112.112.112"],
        "dns.google": ["8.8.8.8", "8.8.4.4"],
        "family.cloudflare-dns.com": ["1.1.1.3", "1.0.0.3"],
        "dns.adguard-dns.com": ["94.140.14.14", "94.140.15.15"],
    ]

    public static func matching(upstreamSetting text: String) -> DNSResolverPreset? {
        let lines = text.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard lines.count == 1 else { return nil }
        return all.first { $0.address.caseInsensitiveCompare(lines[0]) == .orderedSame }
    }

    public static let backupOrder: [DNSUpstream] = [.cloudflare, .google, .quad9]

    static let unfilteredHosts: [String: Set<String>] = [
        "Cloudflare, Inc.": ["1.1.1.1", "1.0.0.1", "cloudflare-dns.com", "one.one.one.one"],
        "Google LLC": ["dns.google", "8.8.8.8", "8.8.4.4"],
        "Quad9 Foundation": ["dns.quad9.net", "9.9.9.9", "149.112.112.112"],
    ]

    public static func backups(after own: [DNSUpstream]) -> [DNSUpstream] {
        let operators = own.map(unfilteredOperator(of:))
        guard !own.isEmpty, !operators.contains(nil) else { return [] }
        let chosen = Set(operators.compactMap { $0 })
        let room = max(0, DNSUpstreamSet.maximumUpstreams - own.count)
        return Array(backupOrder.filter { backup in
            guard let name = unfilteredOperator(of: backup) else { return false }
            return !chosen.contains(name)
        }.prefix(room))
    }

    static func unfilteredOperator(of upstream: DNSUpstream) -> String? {
        if case .plain = upstream.kind { return nil }
        guard let host = upstream.host.map(DomainName.normalize) else { return nil }
        return unfilteredHosts.first { _, hosts in
            hosts.contains(host) && upstream.addresses.allSatisfy { hosts.contains($0) }
        }?.key
    }

    private static func make(_ name: String, _ address: String, _ operatorName: String, _ jurisdiction: String, _ site: String) -> DNSResolverPreset {
        guard let website = URL(string: site) else { preconditionFailure("preset website does not parse: \(site)") }
        return DNSResolverPreset(name: name, address: address, operatorName: operatorName, jurisdiction: jurisdiction, website: website)
    }
}
