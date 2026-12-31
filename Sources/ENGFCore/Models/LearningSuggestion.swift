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
            return LearningSuggestion(advice: .ask, reason: tr("Not signed by a verified developer, so eNGF keeps asking."))
        }
        guard !servers.isEmpty else {
            return LearningSuggestion(advice: .ask, reason: tr("It reached addresses without names, so eNGF keeps asking."))
        }
        var found: [ServerMatcher: TrackerCatalog.Match] = [:]
        for server in servers {
            if let match = trackers.match(host: server.host), !match.tracker.isNeeded { found[server.matcher] = match }
        }
        let names = Set(found.values.map { "\($0.tracker.name) (\($0.tracker.company))" }).sorted()
        let isApple = signing.kind == .appleSystem, signer = signing.signerName ?? tr("a verified developer")
        if found.count == servers.count {
            return LearningSuggestion(advice: .ask, reason: tr("It only reached known trackers: \(names.joined(separator: ", "))."))
        }
        guard !found.isEmpty else {
            return LearningSuggestion(advice: .allowServers(except: []), reason: isApple
                ? tr("Apple system software, no known trackers among its servers.")
                : tr("Signed by \(signer), no known trackers among its servers."))
        }
        let left = names.joined(separator: ", ")
        return LearningSuggestion(advice: .allowServers(except: Set(found.keys)),
                                  reason: isApple ? tr("Apple system software. Left out, known trackers: \(left).")
                                      : tr("Signed by \(signer). Left out, known trackers: \(left)."))
    }
}
