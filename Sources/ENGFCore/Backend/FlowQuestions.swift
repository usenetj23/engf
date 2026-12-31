import ENGFRust
import Foundation

extension OpenFlows {
    public struct Allowed {
        var suspect: (id: UUID, hasRead: Bool)?
        var isLoopback, isByRule, onlyMonitors, hasApp, isNewServer: Bool
        var host, server: String

        public init(suspect: (id: UUID, hasRead: Bool)?, isLoopback: Bool, isByRule: Bool, onlyMonitors: Bool, hasApp: Bool, isNewServer: Bool, host: String,
                    server: String) {
            (self.suspect, self.isLoopback, self.isByRule, self.onlyMonitors, self.hasApp, self.isNewServer) = (suspect, isLoopback, isByRule, onlyMonitors, hasApp, isNewServer)
            (self.host, self.server) = (host, server)
        }
    }

    public func question(_ c: Allowed) -> (reason: SuspicionReason?, tells: Bool) {
        var (host, server) = (c.host, c.server)
        let answer = host.withUTF8 { host in
            server.withUTF8 { server in
                engf_questions_ask(flows, EngfAllowed(suspect: c.suspect?.id.halves ?? EngfFlowId(high: 0, low: 0), has_suspect: c.suspect != nil,
                                                      has_read: c.suspect?.hasRead == true, is_loopback: c.isLoopback, is_by_rule: c.isByRule,
                                                      only_monitors: c.onlyMonitors, has_app: c.hasApp, is_new_server: c.isNewServer, host: host.baseAddress,
                                                      host_length: host.count, server: server.baseAddress, server_length: server.count))
            }
        }
        let reason: SuspicionReason? = switch answer & 15 {
        case 1: .signatureInvalid
        case 2: .readSecret
        case 3: .newServer
        default: nil
        }
        return (reason, answer & 16 != 0)
    }

    public func allowServer(_ server: String) {
        var server = server
        server.withUTF8 { engf_questions_allow_server(flows, $0.baseAddress, $0.count) }
    }
}
