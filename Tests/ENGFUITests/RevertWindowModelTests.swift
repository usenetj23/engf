import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Risky changes in the app")
struct RevertWindowModelTests {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func model(store: Store? = nil) throws -> AppModel {
        let m = AppModel(store: try store ?? Store(location: .memory))
        m.clock = { [start] in start }
        m.pushConfiguration()
        return m
    }

    @Test("Silent Deny from the user opens a window; the filter gets its id and deadline but no plan; Keep closes it")
    func keep() throws {
        let m = try model()
        m.setMode(.silentDeny, by: .window)
        let window = try #require(m.revertWindow)
        #expect(window.kinds == [.silentDeny] && window.deadline == start.addingTimeInterval(60))
        #expect(m.revertSecondsLeft(at: start.addingTimeInterval(18)) == 42)
        let sent = try #require(m.engineConfiguration.revertWindow)
        #expect(sent.id == window.id && sent.plan == nil)
        m.keepRiskyChange()
        #expect(m.revertWindow == nil && m.mode == .silentDeny && m.engineConfiguration.revertWindow == nil)
    }

    @Test("Blocking a country from its menu waits for nobody; the same rule for any country does")
    func blockingACountry() throws {
        let m = try model()
        m.bootstrapDefaults()
        m.pushConfiguration()
        m.presentNewRuleEditor(blockingCountry: "CN", name: "China")
        var request = try #require(m.ruleEditorRequest)
        #expect(m.commitRuleEditor(request) && m.revertWindow == nil)
        #expect(m.rule(id: request.rule.id)?.isEnabled == true)
        request.rule.condition.geo = .any
        #expect(m.updateRule(request.rule) && m.revertWindow?.kinds == [.denyAll])
    }

    @Test("engfctl risky keep keeps the change, also while Settings are locked; with nothing waiting it fails")
    func keepFromCommandLine() async throws {
        let m = try model()
        m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false }
        m.setMode(.silentDeny, by: .window)
        #expect(m.revertWindow != nil)
        m.updateSettings(by: .window) { $0.settingsEditingProtected = true }
        m.settingsUnlocked = false
        let keep = try #require(ControlRequest(arguments: ["risky", "keep"]))
        #expect(await m.handleControl(keep).ok)
        #expect(m.revertWindow == nil && m.mode == .silentDeny)
        #expect(await m.handleControl(keep).ok == false)
    }

    @Test("Revert Now puts the earlier mode back, also while Settings are locked")
    func revertWhileLocked() throws {
        let m = try model()
        m.setMode(.silentDeny, by: .window)
        #expect(m.revertWindow?.kinds == [.silentDeny])
        m.updateSettings(by: .window) { $0.settingsEditingProtected = true }
        m.settingsUnlocked = false
        #expect(m.isSettingsLocked)
        m.revertRiskyChange()
        #expect(m.mode == .alert && m.revertWindow == nil)
    }

    @Test("The filter's notice for the open window puts the app's own state back; another id is ignored")
    func filterReverted() throws {
        let m = try model()
        m.addGroup(name: "Mine")
        let rule = try #require(m.addCatchAllRule())
        let window = try #require(m.revertWindow)
        #expect(window.kinds == [.denyAll])
        m.handle(.configurationReverted(RevertNotice(id: UUID(), kinds: [.denyAll], at: start)))
        #expect(m.revertWindow != nil && m.rule(id: rule.id)?.isEnabled == true)
        m.handle(.configurationReverted(RevertNotice(id: window.id, kinds: [.denyAll], at: start)))
        #expect(m.revertWindow == nil && m.rule(id: rule.id)?.isEnabled == false)
        #expect(m.lastError?.title == "Change put back")
    }

    @Test("Lockdown, from the user or from eNGF, and any change with the setting off, open no window")
    func noWindow() throws {
        let auto = try model()
        auto.setLockdown(true)
        #expect(auto.lockdown && auto.revertWindow == nil)
        let manual = try model()
        manual.setLockdown(true, by: .window)
        #expect(manual.lockdown && manual.revertWindow == nil)
        let off = try model()
        off.updateSettings(by: .window) { $0.revertRiskyChanges = false }
        off.updateSettings(by: .window) { $0.vpnKillSwitch = true }
        #expect(off.settings.vpnKillSwitch && off.revertWindow == nil)
    }

    @Test("Undoing the change by hand closes the window; a second kind restarts the time")
    func undoAndGrow() throws {
        var now = start
        let m = try model()
        m.clock = { now }
        m.setMode(.silentDeny, by: .window)
        now = now.addingTimeInterval(20)
        m.updateSettings(by: .window) { $0.vpnKillSwitch = true }
        #expect(m.revertWindow?.kinds == [.silentDeny, .vpnKillSwitch])
        #expect(m.revertWindow?.deadline == now.addingTimeInterval(60))
        m.updateSettings(by: .window) { $0.vpnKillSwitch = false }
        m.setMode(.alert, by: .window)
        #expect(m.revertWindow == nil)
    }

    @Test("A window whose deadline passed while eNGF was closed is put back at launch")
    func expiredAtLaunch() async throws {
        let store = try Store(location: .memory)
        let first = try model(store: store)
        first.setMode(.silentDeny, by: .window)
        await first.flushPersistence()
        #expect(try await store.setting(StoreKey.revertWindow)?.isEmpty == false)

        let later = AppModel(store: store)
        later.clock = { [start] in start.addingTimeInterval(3600) }
        await later.load()
        #expect(later.mode == .alert && later.revertWindow == nil)
        await later.flushPersistence()
        #expect(try await store.setting(StoreKey.mode) == OperatingMode.alert.rawValue)
    }

    @Test("A window still open at launch goes on counting")
    func openAtLaunch() async throws {
        let store = try Store(location: .memory)
        let first = try model(store: store)
        first.updateSettings(by: .window) { $0.revertSeconds = 300 }
        first.setMode(.silentDeny, by: .window)
        await first.flushPersistence()
        let later = AppModel(store: store)
        later.clock = { [start] in start.addingTimeInterval(10) }
        await later.load()
        #expect(later.mode == .silentDeny && later.revertWindow?.kinds == [.silentDeny])
        #expect(later.engineConfiguration.revertWindow?.id == first.revertWindow?.id)
    }

    private func timedScanner(_ m: AppModel) throws -> Rule {
        let block = Rule(action: .deny, condition: RuleCondition(server: .host("192.0.2.7")), lifetime: .until(start.addingTimeInterval(600)), groupID: Scanners.groupID)
        return try #require(m.addRule(block))
    }

    @Test("The rules of a risky change are put back with their counters, with the library and without it", arguments: [false, true])
    func rulesPutBack(isLost: Bool) throws {
        let m = try model()
        m.bootstrapDefaults()
        let home = try #require(m.defaultGroup).id
        m.groups.append(RuleGroup(id: Scanners.groupID, name: Scanners.groupName, color: .orange, sortOrder: 90))
        let earlier = try #require(m.addRule(Rule(name: "Before", action: .deny, condition: RuleCondition(server: .host("a.example")), groupID: home)))
        var builtIn = try #require(BuiltInRules.factory(createdAt: start).first)
        builtIn.isEnabled = true
        if m.group(id: builtIn.groupID) == nil { m.groups.append(RuleGroup(id: builtIn.groupID, name: "Shipped", sortOrder: 91)) }
        m.rules.append(builtIn)
        let scanner = try timedScanner(m)
        var edited = earlier
        (edited.name, edited.condition.server) = ("After", .any)
        #expect(m.updateRule(edited, by: .app))
        m.rules = m.rules.map { rule in
            var rule = rule
            if rule.id == earlier.id { (rule.matchCount, rule.lastMatchedAt) = (7, start) }
            return rule
        }
        m.isSetupLost = isLost
        m.lastError = nil
        let order = m.rules.map(\.id)
        let gone = Rule(action: .deny, condition: RuleCondition(), groupID: home)
        m.takeBackRules([earlier, gone], off: [builtIn.id, scanner.id, UUID()])
        let back = try #require(m.rule(id: earlier.id))
        #expect(back.name == "Before" && back.condition == earlier.condition && back.matchCount == 7 && back.lastMatchedAt == start && back.modifiedAt == start)
        #expect(m.rule(id: builtIn.id)?.isEnabled == false)
        #expect(m.rule(id: scanner.id)?.isEnabled == false && m.rule(id: scanner.id)?.lifetime == .forever)
        #expect(m.rules.map(\.id) == order && m.lastError == nil)
    }
}
