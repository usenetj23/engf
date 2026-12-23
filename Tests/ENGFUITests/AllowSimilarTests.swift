import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Allow similar") struct AllowSimilarTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private func alert(_ host: String?) -> PendingAlert {
        PendingAlert(app: AppIdentity(name: "curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .adHoc)),
                     endpoint: Endpoint(host: host, ip: "203.0.113.5", port: 443, transport: .tcp))
    }

    @Test func allowsTheRegistrableDomainAndWithdrawsIt() async throws {
        let m = try model()
        let a = alert("cdn.assets.example.com")
        let before = m.rules.count
        await m.allowSimilar(a, basedOn: AlertDecision(action: .deny, serverScope: .host, portScope: .one, remember: .once))
        #expect(m.rules.count == before + 1)
        let rule = try #require(m.rules.last)
        #expect(rule.action == .allow && rule.condition.server == .domain("example.com") && rule.condition.port == .single(443))
        #expect(m.withdrawableSimilarAnswer?.domain == "example.com")
        m.withdrawSimilarAnswer()
        #expect(m.rules.count == before && m.similarAnswer == nil)
    }

    @Test func isNotOfferedForAnAddress() {
        #expect(AppModel.similarDomain(for: alert(nil), scope: .host) == nil)
        #expect(AppModel.similarDomain(for: alert("203.0.113.5"), scope: .host) == nil)
        #expect(AppModel.similarDomain(for: alert("a.b.example.org"), scope: .host) == "example.org")
    }

    @Test func theUndoOffersOnlyForAShortTime() async throws {
        let m = try model()
        await m.allowSimilar(alert("a.example.com"), basedOn: AlertDecision(action: .allow, remember: .forever))
        #expect(m.withdrawableSimilarAnswer != nil)
        m.clock = { Date().addingTimeInterval(AppModel.similarUndoWindow + 1) }
        #expect(m.withdrawableSimilarAnswer == nil)
    }

    @Test func withdrawingKeepsARuleMadeByTheNextAnswer() async throws {
        let m = try model()
        await m.allowSimilar(alert("a.example.com"), basedOn: AlertDecision(action: .allow, remember: .forever))
        let other = PendingAlert(app: AppIdentity(name: "wget", path: "/usr/bin/wget", signing: CodeSigning(kind: .adHoc)),
                                 endpoint: Endpoint(host: "b.example.net", ip: "203.0.113.6", port: 443, transport: .tcp))
        await m.resolveAlert(other, decision: AlertDecision(action: .allow, serverScope: .host, remember: .forever))
        let count = m.rules.count
        m.withdrawSimilarAnswer()
        #expect(m.rules.count == count - 1)
        #expect(m.rules.contains { $0.condition.server == .host("b.example.net") })
    }

    @Test func withdrawingLeavesARuleEditedToDeny() async throws {
        let m = try model()
        await m.allowSimilar(alert("a.example.com"), basedOn: AlertDecision(action: .allow, remember: .forever))
        let id = try #require(m.similarAnswer?.ruleID)
        m.setRuleAction(id, .deny)
        m.withdrawSimilarAnswer()
        #expect(m.rule(id: id)?.action == .deny && m.similarAnswer == nil)
    }

    @Test func withdrawingAfterTheWindowDoesNothing() async throws {
        let m = try model()
        await m.allowSimilar(alert("a.example.com"), basedOn: AlertDecision(action: .allow, remember: .forever))
        let id = try #require(m.similarAnswer?.ruleID)
        m.clock = { Date().addingTimeInterval(AppModel.similarUndoWindow + 1) }
        m.withdrawSimilarAnswer()
        #expect(m.rule(id: id) != nil)
    }
}
