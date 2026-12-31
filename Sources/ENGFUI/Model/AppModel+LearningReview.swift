import Foundation
import ENGFCore

public struct LearnedServer: Identifiable, Sendable, Hashable {
    public let id: ServerMatcher
    public let title: String
}

public struct LearnedApp: Identifiable, Sendable {
    public let app: AppIdentity
    public let servers: [LearnedServer]
    public let connectionCount: Int
    public let suggestion: LearningSuggestion
    public var id: String { app.id }
}

public enum LearningAnswer: Sendable, Hashable {
    case ask
    case allowListed(Set<ServerMatcher>)
    case allowAnywhere
    case block
}

extension AppModel {
    public func learningReview() -> [LearnedApp] {
        guard let since = settings.learningReviewSince else { return [] }
        let seen = connections.narrowed { $0.direction == .outgoing && $0.lastSeen >= since }
        let undecided = undecidedIDs(among: seen)
        let byApp = Dictionary(grouping: seen.filter { undecided.contains($0.id) }, by: \.app.id)
        return byApp.values.compactMap { list -> LearnedApp? in
            guard let app = list.first?.app else { return nil }
            var titles: [ServerMatcher: String] = [:]
            for connection in list {
                guard let server = learnedRule(.allow, app: app, from: connection, scope: .domain)?.condition.server,
                      server != .any else { continue }
                if case .domain(let name) = server { titles[server] = name } else { titles[server] = connection.endpoint.serverTitle }
            }
            let servers = titles.map { LearnedServer(id: $0.key, title: $0.value) }.sorted { $0.title < $1.title }
            let suggestion = LearningSuggestion.suggest(signing: app.signing,
                                                        servers: servers.map { .init(matcher: $0.id, host: $0.title) },
                                                        trackers: trackerCatalog)
            return LearnedApp(app: app, servers: servers, connectionCount: list.reduce(0) { $0 + $1.connectionCount },
                              suggestion: suggestion)
        }
        .sorted { ($1.connectionCount, $0.app.name) < ($0.connectionCount, $1.app.name) }
    }

    public func applyLearningReview(_ answers: [String: LearningAnswer]) {
        let review = learningReview()
        changeRulesTogether {
            for item in review {
                guard let answer = answers[item.id], let sample = sampleConnection(of: item.app) else { continue }
                switch answer {
                case .ask: continue
                case .allowAnywhere: addLearned(learnedRule(.allow, app: item.app, from: sample, scope: .any))
                case .block: addLearned(learnedRule(.deny, app: item.app, from: sample, scope: .any))
                case .allowListed(let chosen):
                    for server in item.servers where chosen.contains(server.id) {
                        guard var rule = learnedRule(.allow, app: item.app, from: sample, scope: .any) else { continue }
                        rule.id = UUID()
                        rule.condition.server = server.id
                        addLearned(rule)
                    }
                }
            }
        }
        dismissLearningReview()
    }

    public func dismissLearningReview() {
        isLearningReviewShown = false
        updateSettings { $0.learningReviewSince = nil }
    }

    private func sampleConnection(of app: AppIdentity) -> Connection? {
        connections.first { $0.app.id == app.id && $0.direction == .outgoing }
    }

    private func learnedRule(_ action: RuleAction, app: AppIdentity, from connection: Connection,
                             scope: AlertDecision.ServerScope) -> Rule? {
        guard let group = ruleGroup(forNewRuleOf: app) else { return nil }
        let alert = PendingAlert(app: app, endpoint: connection.endpoint, direction: .outgoing,
                                 interface: connection.interface, pid: connection.pid)
        let decision = AlertDecision(action: action, serverScope: scope, portScope: .any, notes: stored("Made in the learning review"))
        return decision.makeRule(for: alert, groupID: group.id, now: clock())
    }

    private func addLearned(_ rule: Rule?) {
        if let rule { addRule(rule) }
    }
}
