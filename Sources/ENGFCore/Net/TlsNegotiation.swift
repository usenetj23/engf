import ENGFRust
import Foundation

public struct TlsServerHello: Sendable, Hashable {
    public let version: UInt16
    public let cipherSuite: UInt16

    public init(version: UInt16, cipherSuite: UInt16) {
        self.version = version; self.cipherSuite = cipherSuite
    }

    public static func parse(_ payload: ArraySlice<UInt8>) -> TlsServerHello? {
        PcapCore.serverHello(payload).map { TlsServerHello(version: $0.version, cipherSuite: $0.cipherSuite) }
    }

    public static func parse(_ payload: [UInt8]) -> TlsServerHello? {
        parse(payload[0 ..< payload.count])
    }

    public var weakness: String? {
        var parts: [String] = []
        if engf_tls_is_weak_version(version) {
            let old = switch version { case 0x0302: "TLS 1.1"; case 0x0301: "TLS 1.0"; case 0x0300: "SSL 3.0"; default: stored("SSL 2 or older") }
            parts.append(old)
        }
        if let suite = [nil, "Export", "NULL", "RC4"][Int(engf_tls_weak_suite(cipherSuite))] {
            parts.append(stored("\(suite) cipher suite \(String(format: "0x%04X", cipherSuite))"))
        }
        return parts.isEmpty ? nil : parts.joined(separator: ", ")
    }
}
