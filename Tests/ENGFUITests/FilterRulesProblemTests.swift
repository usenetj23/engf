import ENGFCore
import Foundation
import Testing
@testable import ENGFUI

@MainActor @Suite("Rules the filter does not run") struct FilterRulesProblemTests {
    private func model(countries: (@Sendable (String) -> String?)? = nil) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator(countryLookup: countries))
        m.isLoaded = true
        m.groups = [RuleGroup(name: "Mine")]
        return m
    }

    private func rule(_ m: AppModel, _ server: ServerMatcher) -> Rule {
        Rule(name: "Odd one", action: .deny, condition: RuleCondition(server: server), groupID: m.groups[0].id)
    }

    @Test func aRuleTheFilterCannotUseIsMarkedUntilItIsOff() throws {
        let m = try model(), bad = rule(m, .regex("(")), good = rule(m, .host("a.example"))
        m.settings.notificationsEnabled = false
        m.rules = [bad, good]
        m.pushConfiguration()
        #expect(m.problem(of: bad)?.contains("Odd one") == true && m.problem(of: good) == nil)
        #expect(m.filterRulesProblem?.contains("Odd one") == true)
        m.rules[0].isEnabled = false
        m.pushConfiguration()
        #expect(m.filterRulesProblem == nil && m.problem(of: bad) == nil)
    }

    @Test func aRefusalStaysVisibleUntilTheFilterHoldsTheRules() throws {
        let m = try model()
        m.settings.notificationsEnabled = false
        m.extensionHealth.lastSeen = Date()
        #expect(m.filterRulesProblem == nil)
        for kind in [ConfigurationFault.Kind.rejected, .rejectedFirst, .onlyEssentials, .unusableSaved, .keyUnavailable] {
            m.extensionHealth.fault = ConfigurationFault(kind: kind, reason: "why")
            #expect(m.filterRulesProblem?.contains("why") == true)
        }
        m.extensionHealth.fault = ConfigurationFault(kind: .notSaved, reason: "why")
        #expect(m.filterRulesProblem == nil)
        m.extensionHealth.isInSync = false
        #expect(m.filterRulesProblem != nil)
        m.extensionHealth.lastSeen = nil
        #expect(m.filterRulesProblem == nil)
    }

    @Test func aLaunchDoesNotTellTheSameProblemAgain() async throws {
        let store = try Store(location: .memory)
        func launched() -> (AppModel, () -> Int) {
            let m = AppModel(store: store)
            var posted = 0
            m.isLoaded = true
            m.settings.notificationsEnabled = true
            m.postNotification = { _, _, _ in posted += 1 }
            m.groups = [RuleGroup(name: "Mine")]
            return (m, { posted })
        }
        let (first, told) = launched()
        first.rules = [rule(first, .regex("("))]
        first.pushConfiguration()
        #expect(told() == 1)
        await withCheckedContinuation { first.persist(.barrier($0)) }
        let saved = try #require(try await store.setting(StoreKey.heldBackProblems))
        let (second, toldAgain) = launched()
        second.heldBackTold = saved
        second.rules = [rule(second, .regex("("))]
        second.pushConfiguration()
        #expect(toldAgain() == 0 && second.filterRulesProblem != nil)
        let (third, toldOther) = launched()
        third.heldBackTold = saved
        third.rules = [rule(third, .regex("("))]
        third.rules[0].name = "Another one"
        third.pushConfiguration()
        #expect(toldOther() == 1)
        third.rules = []
        third.pushConfiguration()
        await withCheckedContinuation { third.persist(.barrier($0)) }
        #expect(try await store.setting(StoreKey.heldBackProblems) == "")
    }

    @Test func aProblemThatWentWhileClosedIsToldAgain() async throws {
        let store = try Store(location: .memory), m = AppModel(store: store)
        var posted = 0
        m.isLoaded = true
        m.settings.notificationsEnabled = true
        m.postNotification = { _, _, _ in posted += 1 }
        m.groups = [RuleGroup(name: "Mine")]
        m.rules = [rule(m, .regex("("))]
        m.heldBackTold = ConfigurationValidator.check(m.engineConfiguration).filter(\.holdsBack).map(\.text).joined(separator: "\n")
        m.rules[0].isEnabled = false
        m.pushConfiguration()
        #expect(m.heldBackTold.isEmpty && posted == 0)
        await withCheckedContinuation { m.persist(.barrier($0)) }
        #expect(try await store.setting(StoreKey.heldBackProblems) == "")
        m.rules[0].isEnabled = true
        m.pushConfiguration()
        #expect(posted == 1)
    }

    @Test func heldBackChangesAreToldOnce() throws {
        let m = try model()
        var posted: [String] = []
        m.settings.notificationsEnabled = true
        m.postNotification = { _, body, _ in posted.append(body) }
        m.pushConfiguration()
        #expect(posted.isEmpty)
        m.rules = [rule(m, .regex("(")), rule(m, .host("a.example"))]
        m.pushConfiguration()
        m.rules[1].isEnabled = false
        m.pushConfiguration()
        #expect(posted.count == 1 && posted.first?.contains("Odd one") == true)
        m.rules = []
        m.pushConfiguration()
        m.rules = [rule(m, .regex("["))]
        m.pushConfiguration()
        #expect(posted.count == 2)
    }

    @Test func thePanelAndTheCommandLineSayIt() async throws {
        let m = try model()
        m.settings.notificationsEnabled = false
        m.status = .active
        let before = await m.handleControl(ControlRequest(command: .status)).output
        #expect(!before.contains("not in force") && m.menuBarStatusText != m.filterRulesNote)
        m.rules = [rule(m, .regex("("))]
        m.pushConfiguration()
        #expect(m.menuBarStatusText == m.filterRulesNote)
        #expect(await m.handleControl(ControlRequest(command: .status)).output.contains("Odd one"))
        let changed = m.withRulesProblem(ControlResponse(ok: true, output: "done"), json: false)
        #expect(changed.output.hasPrefix("done\nNot in force: ") && changed.output.contains("Odd one"))
        let json = ControlResponse(ok: true, output: "{}")
        #expect(m.withRulesProblem(json, json: true) == json)
    }

    @Test func theStripSaysWhatTheFilterHas() throws {
        let m = try model()
        m.settings.notificationsEnabled = false
        m.rules = [rule(m, .regex("("))]
        m.pushConfiguration()
        #expect(m.filterRulesProblem?.contains("not used until") == true)
        m.extensionHealth.lastSeen = Date()
        #expect(m.filterRulesProblem?.contains("keeps the rules it has") == true)
        m.extensionHealth.fault = ConfigurationFault(kind: .rejected, reason: "why")
        #expect(m.filterRulesProblem?.contains("keeps the rules it has") == true)
        for kind in [ConfigurationFault.Kind.rejectedFirst, .onlyEssentials, .unusableSaved, .keyUnavailable] {
            m.extensionHealth.fault = ConfigurationFault(kind: kind, reason: "why")
            #expect(m.filterRulesProblem?.contains("has no rules from eNGF") == true)
        }
    }

    @Test func aSeparatorWithoutItsScheduleHoldsNothingBack() throws {
        let m = try model(), inside = rule(m, .host("a.example")), list = Blocklist(name: "Ads", source: .imported(path: "ads.txt"), isEnabled: true, entries: [])
        m.settings.notificationsEnabled = false
        m.rules = [inside]
        m.blocklists = [list]
        m.ruleSeparators = [RuleSeparator(name: "Nights", color: .blue, members: [inside.id, list.id])]
        m.ruleSeparators[0].scheduleID = UUID()
        m.pushConfiguration()
        #expect(m.problem(of: inside)?.contains("only blocks") == true && m.filterRulesProblem == nil)
        #expect(m.listSchedules.isEmpty && ConfigurationValidator.problems(in: m.engineConfiguration).isEmpty)
    }

    @Test func enginesOnTheSideKnowTheCountries() throws {
        let m = try model(countries: { _ in "DE" })
        var c = m.engineConfiguration
        var abroad = rule(m, .any)
        abroad.condition.geo = .countries(["DE"])
        (c.rules, c.groups, c.mode, c.profile, c.filterEnabled) = ([abroad], m.groups, .silentAllow, nil, true)
        let request = ConnectionRequest(app: AppIdentity(name: "a", path: "/a", signing: .adHoc), host: nil, ip: "203.0.113.5", port: 443)
        #expect(m.engineAside(for: c).evaluate(request).action == .deny)
        #expect(RuleSimulation.run(request, configuration: c, countryLookup: { _ in "DE" }).verdict.action == .deny)
        #expect(RuleSimulation.run(request, configuration: c).verdict.action == .allow)
    }
}
