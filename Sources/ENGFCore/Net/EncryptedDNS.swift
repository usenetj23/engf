import Foundation

public enum EncryptedDNS: Sendable, Equatable {
    case https(url: URL, servers: [String])
    case tls(name: String, servers: [String])

    public static func parse(_ text: String) -> EncryptedDNS? {
        guard let upstream = DNSUpstream.parse(text) else { return nil }
        switch upstream.kind {
        case .doh(let address):
            guard let url = URL(string: address), let host = url.host else { return nil }
            return .https(url: url, servers: servers(for: host, upstream))
        case .dot(let host, let port):
            guard port == 853 else { return nil }
            return .tls(name: host, servers: servers(for: host, upstream))
        case .plain, .doq:
            return nil
        }
    }

    private static func servers(for host: String, _ upstream: DNSUpstream) -> [String] {
        IPAddress(host) == nil ? upstream.bootstrapAddresses : [host]
    }

    public var text: String {
        switch self {
        case .https(let url, _): url.absoluteString
        case .tls(let name, _): "\(name):853"
        }
    }
}
