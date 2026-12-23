import Foundation
import Network
import Security

enum DNSBootstrap {
    static func target(host: String, addresses: [String]) -> (connect: String, serverName: String?) {
        guard let first = addresses.first, IPAddress(host) == nil else { return (host, nil) }
        return (first, host)
    }

    static func connectLimit(_ limit: TimeInterval, below timeout: TimeInterval, _ giveUp: @escaping @Sendable () -> Void) -> Task<Void, Never>? {
        guard limit < timeout else { return nil }
        return Task {
            guard (try? await Task.sleep(for: .seconds(limit))) != nil else { return }
            giveUp()
        }
    }

    static func tls(serverName: String?, alpn: String? = nil) -> NWProtocolTLS.Options {
        let options = NWProtocolTLS.Options()
        if let alpn { sec_protocol_options_add_tls_application_protocol(options.securityProtocolOptions, alpn) }
        if let serverName { checkName(serverName, options.securityProtocolOptions) }
        return options
    }

    static func quic(serverName: String?) -> NWProtocolQUIC.Options {
        let options = NWProtocolQUIC.Options(alpn: ["doq"])
        if let serverName { checkName(serverName, options.securityProtocolOptions) }
        return options
    }

    private static let verifyQueue = DispatchQueue(label: "io.github.usenetj23.engf.dns.verify")

    private static func checkName(_ serverName: String, _ options: sec_protocol_options_t) {
        sec_protocol_options_set_tls_server_name(options, serverName)
        sec_protocol_options_set_verify_block(options, { _, trustRef, complete in
            let trust = sec_trust_copy_ref(trustRef).takeRetainedValue()
            SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, serverName as CFString))
            complete(SecTrustEvaluateWithError(trust, nil))
        }, verifyQueue)
    }
}
