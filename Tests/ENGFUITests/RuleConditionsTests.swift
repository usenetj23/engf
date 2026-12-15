import AppKit
import SwiftUI
import Testing
@testable import ENGFUI
@testable import ENGFCore

@MainActor @Suite("Rule conditions of a connection") struct RuleConditionsTests {
    func model() throws -> (AppModel, Connection, vpnRule: Rule, blockAll: Rule) {
        let m = AppModel.preview
        let group = try #require(m.defaultGroup)
        var rdp = Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: "Slack", path: T.slack.path, identifyBy: .path)), server: .cidr(CIDR("10.22.200.208")!),
                                                              port: .single(3389)), groupID: group.id)
        rdp.vpn = .required
        let vpnRule = try #require(m.addRule(rdp))
        let blockAll = try #require(m.addCatchAllRule())
        let c = Connection(app: T.slack, endpoint: Endpoint(host: nil, ip: "10.22.200.208", port: 3389, transport: .tcp),
                           interface: .ethernet, verdict: Verdict(action: .deny, source: .rule(blockAll.id), reason: "Block all"))
        m.connections = [c]
        return (m, c, vpnRule, blockAll)
    }

    @Test func theVPNConditionIsTheOneNotMet() throws {
        let (m, c, vpnRule, blockAll) = try model()
        let explained = m.ruleExplanations(for: c)
        #expect(explained.first?.rule.id == blockAll.id && explained.first?.decided == true)
        let rdp = try #require(explained.first { $0.rule.id == vpnRule.id })
        #expect(rdp.failed.map(\.kind) == [.vpn])
        #expect(RuleCheckText.text(.vpn, rule: rdp.rule, model: m) == "Only through a VPN")
        #expect(RuleCheckText.text(.port, rule: rdp.rule, model: m) == "Port: 3389")
    }

    @Test func aRuleHeldOffByItsSectionSaysSo() throws {
        let m = AppModel.preview
        let group = try #require(m.defaultGroup)
        let rule = Rule(action: .deny, condition: RuleCondition(app: .app(AppRef(name: "Slack", path: T.slack.path, identifyBy: .path)),
                                                                port: .single(443)), groupID: group.id)
        let added = try #require(m.addRule(rule))
        let section = m.addSeparator(name: "Work", color: .blue)
        m.assign([added.id], toSeparator: section.id)
        m.setSeparator(section.id, active: false)
        let c = Connection(app: T.slack, endpoint: Endpoint(host: nil, ip: "203.0.113.5", port: 443, transport: .tcp),
                           interface: .ethernet, verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: ""))
        let explained = try #require(m.ruleExplanations(for: c).first { $0.rule.id == added.id })
        #expect(explained.failed.map(\.kind) == [.sectionOn])
        #expect(RuleCheckText.text(.sectionOn, rule: explained.rule, model: m) == "Section turned on")
    }

    @Test func rendersWhenAskedFor() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let (m, c, _, _) = try model()
        let view = Form { RuleConditionsSection(connection: c, showsEmpty: true) }.formStyle(.grouped).environment(m)
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(view, size: CGSize(width: 380, height: 420), appearance: scheme,
                                     to: URL(fileURLWithPath: dir).appendingPathComponent("rule-conditions-\(name).png"))
        }
    }
}

@Suite("Appearance choices") @MainActor struct AppearanceChoiceTests {
    @Test func everyProfileIconIsASystemSymbol() {
        for option in ProfileAppearance.options {
            #expect(NSImage(systemSymbolName: option.symbol, accessibilityDescription: nil) != nil, "\(option.symbol)")
        }
        #expect(Set(ProfileAppearance.options.map(\.symbol)).count == ProfileAppearance.options.count)
    }

    @Test func aColourFromANewerVersionReadsAsGray() throws {
        let decoded = try JSONDecoder().decode([GroupColor].self, from: Data(#"["coral","ultraviolet"]"#.utf8))
        #expect(decoded == [.coral, .gray])
        #expect(GroupColor.allCases.count >= 20)
    }
}
