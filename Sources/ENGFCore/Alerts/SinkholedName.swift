import Foundation

public enum SinkholedName {
    public static func findings(connections: [Connection], sinkhole: IPAddress?, policy: () -> DNSFirewallPolicy) -> [SecurityAlert] {
        guard let sinkhole else { return [] }
        let candidates = connections.filter {
            $0.direction == .outgoing && IPAddress($0.endpoint.ip) == sinkhole && !($0.endpoint.host ?? "").isEmpty
        }
        guard !candidates.isEmpty else { return [] }
        let rules = policy()
        var byName: [String: [Connection]] = [:]
        for c in candidates {
            let name = DomainName.normalize(c.endpoint.host ?? "")
            guard case .blocked(_, .sinkhole(let addresses)) = rules.evaluate(name: name, activeProfile: "default"),
                  addresses.contains(sinkhole) else { continue }
            byName[name, default: []].append(c)
        }
        return byName.map { name, conns in
            let apps = Array(Set(conns.map(\.app.name))).sorted()
            return SecurityAlert(kind: .sinkholedName, severity: .warning,
                                 message: "\(apps.joined(separator: ", ")) connected to \(name) at the sinkhole address \(sinkhole.description), which DNS Protection answered because the name is blocked",
                                 entity: name, appNames: apps, occurredAt: conns.map(\.lastSeen).max() ?? .distantPast)
        }
    }
}
