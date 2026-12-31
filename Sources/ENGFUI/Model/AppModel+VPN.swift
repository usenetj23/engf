import Foundation
import ENGFCore

extension AppModel {
    private func uncoveredPorts(of vpn: VPNServer, server: ServerMatcher) -> [UInt16] {
        vpn.ports.filter { port in
            !rules.contains { rule in
                let c = rule.condition
                return rule.isEnabled && rule.action == .allow && c.app == .any && c.server == server
                    && c.transport.matches(.udp) && c.port.matches(port)
            }
        }
    }

    public var vpnServersWithoutRules: [VPNServer] {
        var seen: Set<String> = []
        return vpnServers.filter { vpn in
            guard let server = vpn.matcher, seen.insert("\(vpn.server) \(vpn.ports)").inserted else { return false }
            return !uncoveredPorts(of: vpn, server: server).isEmpty
        }
    }

    public func addRules(for vpn: VPNServer) {
        guard let server = vpn.matcher else { return }
        guard let group = defaultGroup else { fail(tr("No rule group"), tr("Create a rule group first.")); return }
        for port in uncoveredPorts(of: vpn, server: server) {
            let condition = RuleCondition(app: .any, server: server, port: .single(port), transport: .udp)
            placeOnTop(addRule(Rule(name: vpn.name, action: .allow, condition: condition, groupID: group.id)))
        }
    }
}
