import Foundation
import ENGFCore

public struct SimilarAnswer: Equatable, Sendable {
    public var ruleID: UUID
    public var condition: RuleCondition
    public var appName: String
    public var domain: String
    public var at: Date
    public var addedEntry: String?
}

extension AppModel {
    static let similarUndoWindow: TimeInterval = 120

    nonisolated static func similarDomain(for alert: PendingAlert, scope: AlertDecision.ServerScope) -> String? {
        guard let host = alert.endpoint.host, IPAddress(host) == nil else { return nil }
        let base = DomainName.baseDomain(of: host)
        if case .within(let chosen) = scope, DomainName.matches(host: base, domain: chosen) { return chosen }
        return base
    }

    var withdrawableSimilarAnswer: SimilarAnswer? {
        similarAnswer.flatMap { clock().timeIntervalSince($0.at) < Self.similarUndoWindow ? $0 : nil }
    }

    public func allowSimilar(_ alert: PendingAlert, basedOn decision: AlertDecision) async {
        guard let domain = Self.similarDomain(for: alert, scope: decision.serverScope) else { return }
        var widened = decision
        widened.action = .allow
        if widened.serverScope != .within(domain) { widened.serverScope = .domain }
        if widened.remember == .once { widened.remember = .hour }
        let known = Set(rules.map(\.id))
        let made = await resolveAlert(alert, decision: widened)
        similarAnswer = made.map { rule in
            SimilarAnswer(ruleID: rule.id, condition: rule.condition, appName: alert.app.name, domain: domain, at: clock(),
                          addedEntry: known.contains(rule.id) || rule.condition.server == .group(rule.id) ? RuleFolding.entry(for: .domain(domain)) : nil)
        }
    }

    public func withdrawSimilarAnswer() {
        guard let answer = withdrawableSimilarAnswer else { similarAnswer = nil; return }
        guard let rule = rule(id: answer.ruleID), rule.action == .allow, rule.condition == answer.condition else {
            similarAnswer = nil
            return
        }
        guard permitsChange(by: .user, raisesProtection: true) else { return }
        if let entry = answer.addedEntry {
            guard removeServer(entry, fromListOf: answer.ruleID) != .refused else { return }
        } else {
            deleteRule(answer.ruleID, by: .app)
        }
        similarAnswer = nil
    }
}
