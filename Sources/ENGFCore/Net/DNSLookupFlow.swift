import ENGFRust
import Foundation

public enum DNSLookupFlow {
    public static func isLookup(udp: Bool, port: UInt16, direction: TrafficDirection) -> Bool {
        engf_dns_is_lookup(udp, port, direction == .outgoing)
    }

    public static func isSystemResolver(_ app: AppIdentity) -> Bool {
        var path = app.path
        return path.withUTF8 { engf_dns_is_system_resolver($0.baseAddress, $0.count, app.signing.kind == .appleSystem) }
    }

    public enum AliasScope: Sendable, Equatable {
        case everyone
        case program(String)
        case nobody
    }

    public static func aliasScope(source: DNSProxyEngine.AnswerSource, server: String, port: UInt16, systemServers: [String],
                                  asker: () -> AppIdentity?) -> AliasScope {
        var server = server, system = systemServers.joined(separator: "\n")
        let code: UInt8 = switch source { case .shared: 0; case .program: 1; case .original: 2 }
        func scope(_ asker: UInt8) -> UInt8 {
            server.withUTF8 { server in
                system.withUTF8 { engf_seen_names_alias_scope(code, server.baseAddress, server.count, port, $0.baseAddress, $0.count, asker) }
            }
        }
        let first = scope(0)
        guard first == 3 else { return first == 1 ? .everyone : .nobody }
        guard let asker = asker(), !asker.path.isEmpty else { return .nobody }
        return switch scope(isSystemResolver(asker) ? 2 : 3) {
        case 1: .everyone
        case 2: .program(asker.id)
        default: .nobody
        }
    }

    public static func judgedName(_ claimed: String?, isLookup: Bool, proxyAnswers: (String) -> Bool) -> String? {
        guard isLookup, let claimed, proxyAnswers(claimed) else { return claimed }
        return nil
    }
}
