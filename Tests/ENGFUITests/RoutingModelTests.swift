import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Routing in the rule editor and the model") struct RoutingModelTests {
    private func draft(_ action: RuleAction) -> RuleDraft {
        RuleDraft(rule: Rule(action: action, condition: RuleCondition(), groupID: UUID()))
    }

    @Test func aRouteIsKeptOnAllowRulesOnly() throws {
        var allow = draft(.allow)
        allow.routeKind = .interface
        allow.routeInterface = "en7"
        allow.routeIfUnavailable = .block
        allow.serviceClass = .background
        guard case .success(let rule) = allow.build() else { Issue.record("did not build"); return }
        #expect(rule.routeVia == .interface(name: "en7") && rule.routeIfUnavailable == .block && rule.serviceClass == .background)
        let reopened = RuleDraft(rule: rule)
        #expect(reopened.routeKind == .interface && reopened.routeInterface == "en7" && reopened.serviceClass == .background)
        var deny = RuleDraft(rule: rule)
        deny.action = .deny
        guard case .success(let denied) = deny.build() else { Issue.record("did not build"); return }
        #expect(denied.routeVia == nil && denied.routeIfUnavailable == nil && denied.serviceClass == nil)
    }

    @Test func aProxyNeedsAnAddressAndAPort() {
        var socks = draft(.allow)
        socks.routeKind = .socks5
        socks.proxyHost = "10.0.0.2"
        socks.proxyPort = "0"
        guard case .failure = socks.build() else { Issue.record("port 0 must not build"); return }
        socks.proxyPort = "1080"
        guard case .success(let rule) = socks.build() else { Issue.record("did not build"); return }
        #expect(rule.routeVia == .socks5(host: "10.0.0.2", port: 1080) && rule.routeIfUnavailable == nil)
        socks.proxyHost = "not a host"
        guard case .failure = socks.build() else { Issue.record("a bad address must not build"); return }
    }

    @Test func theProxyIsWantedOnlyWhileARuleAsksAndRoutingIsOn() throws {
        let model = AppModel(store: try Store(location: .memory))
        var asked: [Bool] = []
        model.onRoutingChanged = { asked.append($0) }
        model.refreshRouting()
        #expect(asked.last == false)
        let group = model.groups.first ?? model.addGroup(name: "Routes")
        var rule = Rule(action: .allow, condition: RuleCondition(), groupID: group.id)
        rule.routeVia = .interface(name: "en7")
        rule.routeIfUnavailable = .block
        _ = model.addRule(rule)
        #expect(asked.last == true)
        #expect(model.routingKillSwitchUnguarded)
        model.setRoutingState(.active)
        #expect(!model.routingKillSwitchUnguarded && model.routingStatusText == "On")
        model.updateSettings(by: .user) { $0.routingEnabled = false }
        #expect(asked.last == false && model.routingStatusText == "Off")
    }
}
