import Foundation

public enum DNSUpstreamHealth: Sendable, Hashable {
    case healthy
    case usingBackup(failing: String, backup: String)
    case noneAnswers(failing: String)

    public var severity: Int {
        switch self { case .healthy: 0; case .usingBackup: 1; case .noneAnswers: 2 }
    }

    static let minimumFailures = 3

    public static func assess(_ records: [DNSQueryRecord], primary: String, backups: Set<String>, since: Date) -> DNSUpstreamHealth {
        let relevant = records.filter { record in
            guard record.time >= since, let resolver = record.resolver else { return false }
            return (record.result == .answered || record.result == .failed) && (resolver == primary || backups.contains(resolver))
        }
        guard let lastAnswer = relevant.last(where: { $0.result == .answered }) else {
            return relevant.count >= minimumFailures ? .noneAnswers(failing: primary) : .healthy
        }
        guard let resolver = lastAnswer.resolver, backups.contains(resolver) else { return .healthy }
        return .usingBackup(failing: primary, backup: resolver)
    }
}
