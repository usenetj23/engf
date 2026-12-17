import Foundation

public enum AlertCalibration {
    static func namedAllowRules(_ rules: [Rule]) -> [UUID] {
        var seen: Set<UUID> = []
        return rules.filter { seen.insert($0.id).inserted }.filter { rule in
            guard rule.isEnabled, rule.action == .allow else { return false }
            switch rule.condition.app {
            case .app, .developer, .group: break
            case .any, .tag, .appleServices: return false
            }
            switch rule.condition.server {
            case .host, .domain: return true
            default: return false
            }
        }.map(\.id)
    }


    static let benchmarkResolverAddresses: Set<String> = Set(DNSBenchmarkResolvers.all.map(\.address))

    public static func isOwnTraffic(_ c: Connection) -> Bool {
        if SharedInfrastructure.isOwnTraffic(c.app) { return true }
        return benchmarkResolverAddresses.contains(c.endpoint.ip) && SharedInfrastructure.isSignedByOwnTeam(c.app)
            && (c.app.name == "eNGF" || c.app.path.contains("/eNGF.app/"))
    }
}
