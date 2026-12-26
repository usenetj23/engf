import AppKit
import Foundation
import SwiftUI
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

    @Test func anotherServerKeepsThePortUnlessOneIsTyped() {
        var draft = draft(.allow)
        draft.routeKind = .server
        guard case .failure = draft.build() else { Issue.record("an empty address must not build"); return }
        draft.serverHost = " 10.0.0.2 "
        guard case .success(let same) = draft.build() else { Issue.record("did not build"); return }
        #expect(same.routeVia == .endpoint(host: "10.0.0.2", port: nil) && same.routeIfUnavailable == nil)
        for bad in ["0", "53", "70000", "https"] {
            draft.serverPort = bad
            guard case .failure = draft.build() else { Issue.record("port \(bad) must not build"); return }
        }
        draft.serverPort = "8443"
        draft.routeIfUnavailable = .block
        guard case .success(let rule) = draft.build() else { Issue.record("did not build"); return }
        #expect(rule.routeVia == .endpoint(host: "10.0.0.2", port: 8443) && rule.routeIfUnavailable == .block)
        let reopened = RuleDraft(rule: rule)
        #expect(reopened.routeKind == .server && reopened.serverHost == "10.0.0.2" && reopened.serverPort == "8443")
        #expect(RuleDraft(rule: same).serverPort.isEmpty)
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


    static let work = VPNService(id: "6A1F3C2E-0B7D-4E59-9C1A-2B3D4E5F6071", name: "Work", interface: "utun4")

    @Test func aVPNRouteDefaultsToConnectDirectlyAndRoundTrips() throws {
        var vpn = draft(.allow)
        vpn.routeKind = .vpn
        guard case .success(let any) = vpn.build() else { Issue.record("did not build"); return }
        #expect(any.routeVia == .vpn(serviceID: nil) && any.routeIfUnavailable == nil, "Block only when chosen")
        vpn.routeVPNService = Self.work.id
        vpn.routeIfUnavailable = .block
        guard case .success(let named) = vpn.build() else { Issue.record("did not build"); return }
        #expect(named.routeVia == .vpn(serviceID: Self.work.id) && named.routeIfUnavailable == .block)
        let reopened = RuleDraft(rule: named)
        #expect(reopened.routeKind == .vpn && reopened.routeVPNService == Self.work.id && reopened.routeIfUnavailable == .block)
    }

    @Test func theRuleNamesTheVPNService() throws {
        let model = AppModel(store: try Store(location: .memory))
        model.vpnServices = [Self.work]
        #expect(model.routeText(.vpn(serviceID: Self.work.id)) == "the VPN Work")
        #expect(model.routeText(.vpn(serviceID: nil)) == "any VPN")
        #expect(model.routeText(.vpn(serviceID: "0F9E8D7C-6B5A-4938-8271-605F4E3D2C1B")) == "a VPN not set up on this Mac")
        let group = model.groups.first ?? model.addGroup(name: "Routes")
        var rule = Rule(name: "", action: .allow, condition: RuleCondition(app: .app(AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path))),
                        groupID: group.id)
        rule.routeVia = .vpn(serviceID: Self.work.id)
        rule.routeIfUnavailable = .block
        #expect(model.ruleSentence(rule).contains("via the VPN Work only"))
        rule.routeVia = .vpn(serviceID: nil)
        #expect(model.ruleSentence(rule).contains("via any VPN only"))
    }

    @Test func rendersTheVPNRouteWhenAskedFor() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let model = AppModel.preview
        model.vpnServices = [Self.work, VPNService(id: "0F9E8D7C-6B5A-4938-8271-605F4E3D2C1B", name: "Home", interface: nil)]
        model.routeViaVPN = true
        var vpn = draft(.allow)
        vpn.routeKind = .vpn
        vpn.routeVPNService = Self.work.id
        let view = Form { RuleRoutingFields(draft: .constant(vpn)) }.formStyle(.grouped).environment(model)
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(view, size: CGSize(width: 460, height: 300), appearance: scheme,
                                     to: URL(fileURLWithPath: dir).appendingPathComponent("rule-route-vpn-\(name).png"))
        }
    }

    @Test func rendersAnotherServerWhenAskedFor() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        var server = draft(.allow)
        server.routeKind = .server
        server.serverHost = "10.0.0.2"
        let view = Form { RuleRoutingFields(draft: .constant(server)) }.formStyle(.grouped).environment(AppModel.preview)
        try SnapshotTests.render(view, size: CGSize(width: 460, height: 330), appearance: .aqua,
                                 to: URL(fileURLWithPath: dir).appendingPathComponent("rule-route-server.png"))
    }
}
