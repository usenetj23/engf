import Foundation

public enum DirectDNS {
    static let ports: [UInt16: String] = [53: "DNS", 853: "DNS over TLS"]
    static let systemResolverID = "com.apple.mDNSResponder"
    static let systemResolverPath = "/usr/sbin/mDNSResponder"
    public static let recentWindow: TimeInterval = 600

    public static func findings(connections: [Connection], knownServers: () -> Set<String>, ownBundleID: String, now: Date) -> [SecurityAlert] {
        let since = now.addingTimeInterval(-recentWindow)
        let candidates = connections.filter {
            $0.lastSeen >= since && $0.direction == .outgoing && ports[$0.endpoint.port] != nil && !isSystemOrOwn($0.app, ownBundleID: ownBundleID)
        }
        guard !candidates.isEmpty else { return [] }
        let known = knownServers()
        var byServer: [String: [Connection]] = [:]
        for c in candidates {
            guard let address = IPAddress(c.endpoint.ip), !address.isLoopback, !known.contains(address.description) else { continue }
            byServer[address.description, default: []].append(c)
        }
        return byServer.map { server, conns in
            let names = Array(Set(conns.map(\.app.name))).sorted()
            let protocols = Set(conns.compactMap { ports[$0.endpoint.port] }).sorted().joined(separator: ", ")
            let who = names.joined(separator: ", ")
            return SecurityAlert(kind: .directDNS, severity: .warning,
                                 message: "\(who) asked the DNS server \(server) directly (\(protocols)), not the resolver macOS uses",
                                 entity: server, appNames: names, occurredAt: conns.map(\.lastSeen).max() ?? now)
        }
    }

    static func isSystemOrOwn(_ app: AppIdentity, ownBundleID: String, ownTeamID: String? = OwnSignature.teamID) -> Bool {
        if app.signing.kind == .appleSystem, app.path == systemResolverPath || app.signing.identifier == systemResolverID { return true }
        guard SharedInfrastructure.isSignedByOwnTeam(app, ownTeamID: ownTeamID) else { return false }
        let ids = [app.bundleID, app.helperBundleID, app.signing.identifier].compactMap { $0 }
        return ids.contains { $0 == ownBundleID || $0.hasPrefix(ownBundleID + ".") }
    }
}
