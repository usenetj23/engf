import Foundation
import ENGFCore

public struct SimilarAnswer: Equatable, Sendable {
    public var ruleID: UUID
    public var condition: RuleCondition
    public var appName: String
    public var domain: String
    public var at: Date
}

extension AppModel {
    static let similarUndoWindow: TimeInterval = 120

    nonisolated static func similarDomain(for alert: PendingAlert) -> String? {
        guard let host = alert.endpoint.host, IPAddress(host) == nil else { return nil }
        return DomainName.baseDomain(of: host)
    }

    var withdrawableSimilarAnswer: SimilarAnswer? {
        similarAnswer.flatMap { clock().timeIntervalSince($0.at) < Self.similarUndoWindow ? $0 : nil }
    }

    public func allowSimilar(_ alert: PendingAlert, basedOn decision: AlertDecision) async {
        guard let domain = Self.similarDomain(for: alert) else { return }
        var widened = decision
        widened.action = .allow
        widened.serverScope = .domain
        if widened.remember == .once { widened.remember = .hour }
        let made = await resolveAlert(alert, decision: widened)
        similarAnswer = made.map { SimilarAnswer(ruleID: $0.id, condition: $0.condition, appName: alert.app.name, domain: domain, at: clock()) }
    }

    public func withdrawSimilarAnswer() {
        guard let answer = withdrawableSimilarAnswer else { similarAnswer = nil; return }
        guard let rule = rule(id: answer.ruleID), rule.action == .allow, rule.condition == answer.condition else {
            similarAnswer = nil
            return
        }
        guard permitsChange(by: .user, raisesProtection: true) else { return }
        deleteRule(answer.ruleID)
        similarAnswer = nil
    }
}
