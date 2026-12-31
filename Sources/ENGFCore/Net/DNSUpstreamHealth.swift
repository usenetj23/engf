import ENGFRust
import Foundation

public enum DNSUpstreamHealth: Sendable, Hashable {
    case healthy
    case usingBackup(failing: String, backup: String)
    case noneAnswers(failing: String)

    public var severity: Int {
        switch self { case .healthy: 0; case .usingBackup: 1; case .noneAnswers: 2 }
    }

    public static func assess(_ records: [DNSQueryRecord], primary: String, backups: Set<String>, since: Date) -> DNSUpstreamHealth {
        let relevant = records.filter { record in
            guard record.time >= since, let resolver = record.resolver else { return false }
            return (record.result == .answered || record.result == .failed) && (resolver == primary || backups.contains(resolver))
        }
        let lookups = relevant.map { record -> UInt8 in
            record.result == .failed ? 0 : record.resolver.map(backups.contains) == true ? 2 : 1
        }
        let place = engf_dns_health(lookups, lookups.count)
        if place == -2 { return .noneAnswers(failing: primary) }
        guard place >= 0, let resolver = relevant[Int(place)].resolver else { return .healthy }
        return .usingBackup(failing: primary, backup: resolver)
    }
}
