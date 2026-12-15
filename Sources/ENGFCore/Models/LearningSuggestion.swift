import Foundation

public struct LearningSuggestion: Sendable, Equatable {
    public enum Advice: Sendable, Equatable {
        case ask
        case allowServers(except: Set<ServerMatcher>)
    }

    public var advice: Advice
    public var reason: String

    public struct Server: Sendable {
        public var matcher: ServerMatcher
        public var host: String
        public init(matcher: ServerMatcher, host: String) { self.matcher = matcher; self.host = host }
    }

    public static func suggest(signing: CodeSigning, servers: [Server], trackers: TrackerCatalog) -> LearningSuggestion {
        guard signing.isVerified else {
            return LearningSuggestion(advice: .ask, reason: "Not signed by a verified developer, so eNGF keeps asking.")
        }
        guard !servers.isEmpty else {
            return LearningSuggestion(advice: .ask, reason: "It reached addresses without names, so eNGF keeps asking.")
        }
        var found: [ServerMatcher: TrackerCatalog.Match] = [:]
        for server in servers {
            if let match = trackers.match(host: server.host), !match.tracker.isNeeded { found[server.matcher] = match }
        }
        let names = Set(found.values.map { "\($0.tracker.name) (\($0.tracker.company))" }).sorted()
        let signer = signing.kind == .appleSystem ? "Apple system software" : "Signed by \(signing.signerName ?? "a verified developer")"
        if found.count == servers.count {
            return LearningSuggestion(advice: .ask, reason: "It only reached known trackers: \(names.joined(separator: ", ")).")
        }
        guard !found.isEmpty else {
            return LearningSuggestion(advice: .allowServers(except: []), reason: "\(signer), no known trackers among its servers.")
        }
        return LearningSuggestion(advice: .allowServers(except: Set(found.keys)),
                                  reason: "\(signer). Left out, known trackers: \(names.joined(separator: ", ")).")
    }
}
