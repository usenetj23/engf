import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Settings lock and loosening edits") struct RuleLooseningLockTests {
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

    private func add(_ m: AppModel, _ action: RuleAction, host: String = "chat.example", group: UUID? = nil) throws -> Rule {
        let groupID = try group ?? #require(m.defaultGroup).id
        let condition = RuleCondition(app: .app(T.slack.ref()), server: .host(host), port: .single(443), transport: .any, direction: .outgoing)
        return try #require(m.addRule(Rule(action: action, condition: condition, groupID: groupID)))
    }

    @Test func turningRulesOffWaitsButTurningThemOnDoesNot() throws {
        let m = try model()
        let one = try add(m, .deny), two = try add(m, .allow, host: "b.example")
        lock(m)
        m.setRuleEnabled(one.id, false)
        m.setRulesEnabled([one.id, two.id], false)
        #expect(m.rule(id: one.id)?.isEnabled == true && m.rule(id: two.id)?.isEnabled == true)
        #expect(m.lastError?.title == "Settings are locked")
        m.unlockSettings()
        m.setRulesEnabled([one.id, two.id], false)
        m.lockSettings()
        m.setRulesEnabled([one.id, two.id], true)
        #expect(m.rule(id: one.id)?.isEnabled == true && m.rule(id: two.id)?.isEnabled == true)
    }

    @Test func aLooserActionWaitsAndAStricterOneDoesNot() throws {
        let m = try model()
        let deny = try add(m, .deny), allow = try add(m, .allow, host: "b.example")
        lock(m)
        m.setRuleAction(deny.id, .allow)
        m.setRuleAction(deny.id, .ask)
        #expect(m.rule(id: deny.id)?.action == .deny)
        m.setRuleAction(allow.id, .deny)
        #expect(m.rule(id: allow.id)?.action == .deny)
    }

    @Test func conditionsPriorityAndMovesWaitButRenamingDoesNot() throws {
        let m = try model()
        let allow = try add(m, .allow)
        let other = m.addGroup(name: "Other")
        lock(m)
        var wider = allow
        wider.condition.port = .any
        #expect(!m.updateRule(wider))
        m.setRulePriority(allow.id, true)
        m.moveRule(allow.id, toGroup: other.id)
        #expect(m.rule(id: allow.id)?.condition.port == .single(443) && m.rule(id: allow.id)?.isPriority == false
                && m.rule(id: allow.id)?.groupID != other.id)
        var renamed = allow
        renamed.name = "Chat"
        #expect(m.updateRule(renamed))
        #expect(m.rule(id: allow.id)?.name == "Chat")
        m.unlockSettings()
        #expect(m.updateRule(wider))
    }

    @Test func theRuleEditorStaysOpenWhenTheLockRefuses() throws {
        let m = try model()
        let deny = try add(m, .deny)
        lock(m)
        var edited = deny
        edited.action = .allow
        #expect(!m.commitRuleEditor(RuleEditorRequest(rule: edited, isNew: false)))
        #expect(m.rule(id: deny.id)?.action == .deny)
    }

    @Test func aDecisionThatLoosensAnExistingRuleWaits() throws {
        let m = try model()
        m.handle(.opened(T.flow(T.slack, host: "wss.chat.example", ip: "203.0.113.1")))
        m.refreshConnections()
        let c = try #require(m.connections.first)
        let made = try #require(m.setDecision(.deny, for: c))
        lock(m)
        #expect(m.setDecision(.allow, for: c) == nil)
        #expect(m.rule(id: made.id)?.action == .deny)
    }

    @Test func ruleGroupsTurnOnButNotOff() throws {
        let m = try model()
        let group = m.addGroup(name: "Work")
        lock(m)
        m.setGroupEnabled(group.id, false)
        #expect(m.group(id: group.id)?.isEnabled == true)
        var scoped = try #require(m.group(id: group.id))
        scoped.machineID = "this-mac"
        #expect(!m.updateGroup(scoped))
        var renamed = try #require(m.group(id: group.id))
        renamed.name = "Office"
        renamed.color = .red
        #expect(m.updateGroup(renamed))
        m.unlockSettings()
        m.setGroupEnabled(group.id, false)
        m.lockSettings()
        m.setGroupEnabled(group.id, true)
        #expect(m.group(id: group.id)?.isEnabled == true && m.group(id: group.id)?.name == "Office")
    }

    @Test func aProfileKeepsItsRuleGroupsWhileLocked() throws {
        let m = try model()
        m.profiles = [Profile(name: "Home")]
        let profile = m.profiles[0].id
        let group = m.addGroup(name: "Work")
        m.setGroup(group.id, enabled: true, in: profile)
        lock(m)
        m.setGroup(group.id, enabled: false, in: profile)
        #expect(m.profiles[0].enabledGroupIDs.contains(group.id))
        m.unlockSettings()
        m.setGroup(group.id, enabled: false, in: profile)
        m.lockSettings()
        m.setGroup(group.id, enabled: true, in: profile)
        #expect(m.profiles[0].enabledGroupIDs.contains(group.id), "adding a group to a profile is always allowed")
    }

    @Test func objectGroupsMayOnlyBeRenamedWhileLocked() throws {
        let m = try model()
        let hosts = m.addHostGroup(name: "Servers", entries: ["a.example"])
        let ports = m.addPortGroup(name: "Web", entries: ["443"])
        let apps = m.addAppGroup(name: "Chat", members: [T.slack.ref()])
        lock(m)
        var h = hosts; h.entries = []
        var p = ports; p.entries = ["443", "8443"]
        var a = apps; a.members = []
        m.updateHostGroup(h)
        m.updatePortGroup(p)
        m.updateAppGroup(a)
        #expect(m.hostGroups.first { $0.id == hosts.id }?.entries == ["a.example"])
        #expect(m.portGroups.first { $0.id == ports.id }?.entries == ["443"])
        #expect(m.appGroups.first { $0.id == apps.id }?.members.count == 1)
        var renamed = hosts; renamed.name = "Chat servers"
        m.updateHostGroup(renamed)
        #expect(m.hostGroups.first { $0.id == hosts.id }?.name == "Chat servers")
        h.name = "Chat servers"
        m.updateHostGroup(h, by: .app)
        #expect(m.hostGroups.first { $0.id == hosts.id }?.entries.isEmpty == true, "the app's own bookkeeping goes through")
    }

    @Test func aSeparatorTurnsOnButNotOff() throws {
        let m = try model()
        let separator = m.addSeparator(name: "Work", color: .blue)
        lock(m)
        m.setSeparator(separator.id, active: false)
        #expect(m.ruleSeparators.first { $0.id == separator.id }?.isActive == true)
        m.unlockSettings()
        m.setSeparator(separator.id, active: false)
        m.lockSettings()
        m.setSeparator(separator.id, active: true)
        #expect(m.ruleSeparators.first { $0.id == separator.id }?.isActive == true)
    }

    @Test func readTopToBottomTheOrderStaysWhileLocked() throws {
        let m = try model()
        let deny = try add(m, .deny), allow = try add(m, .allow, host: "b.example")
        m.setTopToBottom(true)
        let before = try #require(m.evaluationOrder)
        lock(m)
        m.moveInOrder([deny.id], before: nil, separator: nil)
        m.moveInOrder([allow.id], before: before.first, separator: nil)
        #expect(m.evaluationOrder == before)
        m.setTopToBottom(false)
        #expect(m.isTopToBottom, "switching the way rules are read waits too")
        m.moveInOrder([allow.id], before: before.first, separator: nil, by: .app)
        #expect(m.evaluationOrder?.first == allow.id, "placing a rule just made goes through")
        m.unlockSettings()
        m.moveInOrder([deny.id], before: m.evaluationOrder?.first, separator: nil)
        #expect(m.evaluationOrder?.first == deny.id)
    }

    @Test func byPrecedenceTheOrderDecidesNothingAndStaysFree() throws {
        let m = try model()
        let group = try #require(m.defaultGroup)
        _ = try add(m, .deny)
        _ = try add(m, .allow, host: "b.example")
        let ids = m.rules(in: group).map(\.id)
        lock(m)
        m.moveRules(in: group, fromOffsets: IndexSet(integer: 0), toOffset: ids.count)
        #expect(m.rules(in: group).map(\.id) != ids)
        #expect(m.lastError == nil)
    }

    @Test func separatorsKeepTheirRulesScheduleAndPlaceWhileLocked() throws {
        let m = try model()
        let rule = try add(m, .deny)
        let group = m.addGroup(name: "Work")
        let separator = m.addSeparator(name: "Work", color: .blue)
        let schedule = m.addSchedule(name: "Office")
        lock(m)
        m.assign([rule.id], toSeparator: separator.id)
        m.assignGroups([group.id], toSeparator: separator.id)
        m.setSchedule(schedule.id, ofSeparator: separator.id)
        var changed = try #require(m.ruleSeparators.first { $0.id == separator.id })
        changed.isOff = true
        m.updateSeparator(changed)
        var stored = try #require(m.ruleSeparators.first { $0.id == separator.id })
        #expect(stored.members.isEmpty && stored.groups == nil && stored.scheduleID == nil && stored.isActive)
        var renamed = stored
        renamed.name = "Office"
        renamed.isCollapsed = true
        m.updateSeparator(renamed)
        stored = try #require(m.ruleSeparators.first { $0.id == separator.id })
        #expect(stored.name == "Office")
        m.unlockSettings()
        m.assign([rule.id], toSeparator: separator.id)
        m.setSchedule(schedule.id, ofSeparator: separator.id)
        stored = try #require(m.ruleSeparators.first { $0.id == separator.id })
        #expect(stored.members == [rule.id] && stored.scheduleID == schedule.id)
    }

    @Test func schedulesMayOnlyBeRenamedWhileLocked() throws {
        let m = try model()
        let schedule = m.addSchedule(name: "Office")
        lock(m)
        var shorter = schedule
        shorter.weekdays = [2]
        m.updateSchedule(shorter)
        #expect(m.schedules.first { $0.id == schedule.id }?.weekdays == schedule.weekdays)
        var renamed = schedule
        renamed.name = "Work hours"
        m.updateSchedule(renamed)
        #expect(m.schedules.first { $0.id == schedule.id }?.name == "Work hours")
        m.unlockSettings()
        m.updateSchedule(shorter)
        #expect(m.schedules.first { $0.id == schedule.id }?.weekdays == [2])
    }

    @Test func bulkEditGoesThroughTheLock() throws {
        let m = try model()
        let deny = try add(m, .deny), allow = try add(m, .allow, host: "b.example")
        lock(m)
        var looser = RuleBulkChange()
        looser.action = .allow
        #expect(m.apply(looser, to: [deny.id]) == nil)
        var off = RuleBulkChange()
        off.isEnabled = false
        #expect(m.apply(off, to: [deny.id, allow.id]) == nil)
        #expect(m.rule(id: deny.id)?.action == .deny && m.rule(id: deny.id)?.isEnabled == true && m.rule(id: allow.id)?.isEnabled == true)
        var stricter = RuleBulkChange()
        stricter.action = .deny
        #expect(m.apply(stricter, to: [allow.id])?.isEmpty == true)
        #expect(m.rule(id: allow.id)?.action == .deny)
    }

    @Test func aSeparatorIsNotRemovedWhileLocked() throws {
        let m = try model()
        let separator = m.addSeparator(name: "Off hours", color: .blue)
        lock(m)
        m.deleteSeparator(separator.id)
        #expect(m.ruleSeparators.contains { $0.id == separator.id })
        m.unlockSettings()
        m.deleteSeparator(separator.id)
        #expect(!m.ruleSeparators.contains { $0.id == separator.id })
    }

    @Test func profilesLoosenOnlyWhenUnlocked() throws {
        let m = try model()
        m.profiles = [Profile(name: "Home", incomingDefault: .deny)]
        let id = m.profiles[0].id
        let schedule = m.addSchedule(name: "Office")
        lock(m)
        m.editProfile(id) { $0.incomingDefault = .allow }
        m.editProfile(id) { $0.trustsLocalNetwork = true }
        m.editProfile(id) { $0.scheduleID = schedule.id }
        #expect(m.profiles[0].incomingDefault == .deny && m.profiles[0].trustsLocalNetwork == nil && m.profiles[0].scheduleID == nil)
        m.editProfile(id) { $0.name = "House"; $0.trustsLocalNetwork = false }
        #expect(m.profiles[0].name == "House" && m.profiles[0].trustsLocalNetwork == false)
        m.unlockSettings()
        m.editProfile(id) { $0.incomingDefault = .allow }
        #expect(m.profiles[0].incomingDefault == .allow)
    }

    @Test func allowingABlockedConnectionLeavesAnExistingAllowAlone() throws {
        let m = try model()
        m.handle(.opened(T.flow(T.slack, host: "wss.chat.example", ip: "203.0.113.1")))
        m.refreshConnections()
        let c = try #require(m.connections.first)
        let group = try #require(m.defaultGroup).id
        let allow = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(T.slack.ref()), server: .host("wss.chat.example"),
                                                                                       port: .any, transport: .any, direction: .outgoing), groupID: group)))
        _ = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref()), server: .host("wss.chat.example"), port: .single(443),
                                                                              transport: .any, direction: .outgoing), groupID: group)))
        lock(m)
        #expect(m.allowAllBlocked([c, c]).isEmpty)
        #expect(m.allowBlocked(c) == nil)
        #expect(m.rule(id: allow.id)?.isPriority == false)
    }

    @Test func restoringBuiltInRulesThatLoosenWaits() throws {
        let m = try model()
        m.acceptAppleServicesOffer()
        let builtIn = try #require(m.rules.first { BuiltInRules.isBuiltIn(ruleID: $0.id) })
        m.rules = m.rules.map { rule in
            guard rule.id == builtIn.id else { return rule }
            var copy = rule
            copy.condition.port = .single(9)
            return copy
        }
        lock(m)
        #expect(m.restoreBuiltInRules() == 0)
        #expect(m.rule(id: builtIn.id)?.condition.port == .single(9))
        m.unlockSettings()
        #expect(m.restoreBuiltInRules() == 1)
    }

    @Test func automaticSeparatorsWaitWhenReadTopToBottom() throws {
        let m = try model()
        m.setTopToBottom(true)
        lock(m)
        m.addAutomaticSeparator(.temporary)
        #expect(!m.ruleSeparators.contains { $0.automatic == .temporary })
        m.setTopToBottom(false, by: .app)
        m.addAutomaticSeparator(.temporary)
        #expect(m.ruleSeparators.contains { $0.automatic == .temporary }, "by precedence it changes no decision")
    }

    @Test func aNetworkStaysBoundWhileLocked() throws {
        let m = try model()
        m.profiles = [Profile(name: "Office")]
        let id = m.profiles[0].id
        let subnet = try #require(CIDR("10.87.200.0/24"))
        let office = try #require(NetworkSignature(subnet: subnet, gatewayMAC: "00:11:22:33:44:55"))
        m.profileNetworks = [id: [office]]
        lock(m)
        m.unbind(office, from: id)
        #expect(m.networks(of: id) == [office])
        m.unlockSettings()
        m.unbind(office, from: id)
        #expect(m.networks(of: id).isEmpty)
    }

    @Test func theFallbackAndProfilesStayWhileLocked() throws {
        let m = try model()
        m.profiles = [Profile(name: "Home", isFallback: true, sortOrder: 0), Profile(name: "Cafe", sortOrder: 1), Profile(name: "Work", sortOrder: 2)]
        let (home, cafe) = (m.profiles[0].id, m.profiles[1].id)
        lock(m)
        m.releaseFallback(home)
        #expect(m.profiles.first { $0.id == cafe }?.isFallback == false)
        #expect(!m.deleteProfile(m.profiles[2].id))
        #expect(m.profiles.count == 3)
        m.unlockSettings()
        m.releaseFallback(home)
        #expect(m.profiles.first { $0.id == cafe }?.isFallback == true)
    }

    @Test func approvingLeavesTheUnapprovedSectionOnlyWhenUnlockedTopToBottom() throws {
        let m = try model()
        var made = try add(m, .allow)
        made.isUnapproved = true
        m.updateRule(made)
        m.setTopToBottom(true)
        m.addAutomaticSeparator(.unapproved)
        lock(m)
        m.approveRule(made.id)
        #expect(m.rule(id: made.id)?.isUnapproved == true)
        m.setTopToBottom(false, by: .app)
        m.approveRule(made.id)
        #expect(m.rule(id: made.id)?.isUnapproved == false, "by precedence approval changes no decision")
    }
}
