import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Settings lock and deleting rules") struct RuleDeletionLockTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private func lock(_ m: AppModel) {
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        #expect(m.isSettingsLocked)
        m.lastError = nil
    }

    @discardableResult
    private func add(_ m: AppModel, _ action: RuleAction, host: String, condition: RuleCondition? = nil,
                     group: UUID? = nil, lifetime: RuleLifetime = .forever) throws -> Rule {
        let groupID = try group ?? #require(m.defaultGroup).id
        let made = RuleCondition(app: .app(T.slack.ref()), server: .host(host), port: .single(443), transport: .any, direction: .outgoing)
        return try #require(m.addRule(Rule(action: action, condition: condition ?? made, lifetime: lifetime, groupID: groupID)))
    }

    @Test(arguments: [RuleAction.deny, .allow, .ask])
    func aSingleRuleStaysWhileLocked(action: RuleAction) throws {
        let m = try model()
        let rule = try add(m, action, host: "chat.example")
        lock(m)
        #expect(!m.deleteRule(rule.id))
        #expect(m.rule(id: rule.id) != nil)
        #expect(m.lastError?.title == "Settings are locked")
        m.unlockSettings()
        #expect(m.deleteRule(rule.id))
        #expect(m.rule(id: rule.id) == nil)
    }

    @Test func severalRulesAndTheUndoOfAllowAllStayWhileLocked() throws {
        let m = try model()
        let ids = try [add(m, .deny, host: "a.example"), add(m, .allow, host: "b.example")].map(\.id)
        lock(m)
        #expect(!m.deleteRules(ids))
        #expect(!m.removeRules(ids))
        #expect(ids.allSatisfy { m.rule(id: $0) != nil })
        m.unlockSettings()
        #expect(m.deleteRules(ids))
        #expect(ids.allSatisfy { m.rule(id: $0) == nil })
    }

    @Test func aRuleGroupStaysWithItsRulesWhileLocked() throws {
        let m = try model()
        let group = m.addGroup(name: "Work")
        let rule = try add(m, .deny, host: "chat.example", group: group.id)
        let empty = m.addGroup(name: "Empty")
        lock(m)
        #expect(!m.deleteGroup(group.id))
        #expect(!m.deleteGroup(empty.id), "a rule group is gated even without rules")
        #expect(m.group(id: group.id) != nil && m.group(id: empty.id) != nil && m.rule(id: rule.id) != nil)
        m.unlockSettings()
        #expect(m.deleteGroup(group.id))
        #expect(m.group(id: group.id) == nil && m.rule(id: rule.id) == nil)
    }

    @Test func objectGroupsKeepTheRulesThatUseThemWhileLocked() throws {
        let m = try model()
        let apps = m.addAppGroup(name: "Chat apps", members: [T.slack.ref()])
        let hosts = m.addHostGroup(name: "Chat servers", entries: ["chat.example"])
        let ports = m.addPortGroup(name: "Chat ports", entries: ["443"])
        let defaultGroup = try #require(m.defaultGroup).id
        try add(m, .deny, host: "", condition: RuleCondition(app: .group(apps.id)), group: defaultGroup)
        try add(m, .deny, host: "", condition: RuleCondition(server: .group(hosts.id)), group: defaultGroup)
        try add(m, .deny, host: "", condition: RuleCondition(port: .group(ports.id)), group: defaultGroup)
        let unused = m.addAppGroup(name: "Unused")
        lock(m)
        #expect(!m.deleteAppGroup(apps.id, deletingRules: true))
        #expect(!m.deleteHostGroup(hosts.id, deletingRules: true))
        #expect(!m.deletePortGroup(ports.id, deletingRules: true))
        #expect(m.rules.count(where: { $0.groupID == defaultGroup }) >= 3)
        #expect(m.appGroups.contains { $0.id == apps.id } && m.hostGroups.contains { $0.id == hosts.id }
                && m.portGroups.contains { $0.id == ports.id })
        #expect(m.deleteAppGroup(unused.id, deletingRules: false), "a group no rule names deletes no rule")
        m.unlockSettings()
        #expect(m.deleteAppGroup(apps.id, deletingRules: true))
        #expect(m.deleteHostGroup(hosts.id, deletingRules: true))
        #expect(m.deletePortGroup(ports.id, deletingRules: true))
    }

    @Test func unblockingAServiceWaitsForUnlockingButBlockingDoesNot() throws {
        let m = try model()
        m.installedServiceApp = { _ in nil }
        let slack = try #require(ServiceCatalog.service("slack"))
        lock(m)
        m.setService(slack, blocked: true)
        #expect(m.isServiceBlocked(slack), "adding rules is not a deletion")
        m.setService(slack, blocked: false)
        #expect(m.isServiceBlocked(slack))
        m.unlockSettings()
        m.setService(slack, blocked: false)
        #expect(!m.isServiceBlocked(slack))
    }

    @Test func replacingAllRulesFromAFileIsRefusedButMergingIsNot() throws {
        let m = try model()
        let kept = try add(m, .deny, host: "chat.example")
        let file = try m.exportRulesJSON()
        let other = try add(m, .deny, host: "other.example")
        lock(m)
        #expect(throws: (any Error).self) { try m.importRules(from: file, mode: .replace) }
        #expect(m.rule(id: other.id) != nil && m.rule(id: kept.id) != nil)
        _ = try m.importRules(from: file, mode: .merge)
        #expect(m.rule(id: other.id) != nil)
        m.unlockSettings()
        _ = try m.importRules(from: file, mode: .replace)
        #expect(m.rule(id: other.id) == nil && m.rule(id: kept.id) != nil)
    }

    @Test func rulesThatEndByThemselvesStillEndWhileLocked() throws {
        let m = try model()
        let rule = try add(m, .allow, host: "chat.example", lifetime: .untilQuit)
        lock(m)
        m.appDidQuit(appID: try #require(T.slack.ref().bundleID))
        #expect(m.rule(id: rule.id) == nil)
        let other = try add(m, .deny, host: "other.example")
        #expect(m.deleteRule(other.id, by: .app), "the app's own bookkeeping is not a user change")
    }

    @Test func engfctlCannotDeleteRulesOrGroupsWhileLocked() async throws {
        let m = try model()
        m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false }
        let group = m.addGroup(name: "Work")
        let rule = try add(m, .deny, host: "chat.example", group: group.id)
        lock(m)
        for line in ["rules delete \(rule.id.uuidString)", "group delete Work"] {
            let request = try #require(ControlRequest(arguments: line.split(separator: " ").map(String.init)))
            let response = await m.handleControl(request)
            #expect(!response.ok && response.exit == ControlExit.refused, "\(line): \(response.output)")
        }
        #expect(m.rule(id: rule.id) != nil && m.group(id: group.id) != nil)
    }
}
