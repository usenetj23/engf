import Foundation

public struct ServerWatch: Sendable, Codable, Hashable {
    public static let maximumKnown = 5_000

    public var path: String
    public var known: Set<String>

    public init(path: String, known: some Sequence<String>) {
        self.path = path
        self.known = Set(known.lazy.map(DomainName.normalize).prefix(Self.maximumKnown))
    }
}

extension RuleEngine.Configuration {
    public func isNewServer(_ hosts: [String], of app: AppIdentity) -> Bool {
        guard !newServerWatches.isEmpty, !monitorOnly, let watch = newServerWatches.first(where: { $0.path == app.path }) else { return false }
        return !hosts.allSatisfy { watch.known.contains(DomainName.normalize($0)) }
    }
}
