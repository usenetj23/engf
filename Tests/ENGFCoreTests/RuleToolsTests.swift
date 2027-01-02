import Foundation
import os
import Testing
@testable import ENGFCore

@Suite("Rule tools: simulation, interface activity, local users") struct RuleToolsTests {
    let group = RuleGroup(name: "Mine")
    let app = AppIdentity(name: "Probe", bundleID: "test.probe", path: "/Applications/Probe.app/Contents/MacOS/Probe", signing: CodeSigning(kind: .unsigned))

    func rule(_ action: RuleAction, host: String, _ edit: (inout RuleCondition) -> Void = { _ in }) -> Rule {
        var condition = RuleCondition(app: .any, server: .host(host))
        edit(&condition)
        return Rule(action: action, condition: condition, createdAt: Date(timeIntervalSince1970: 1_000), groupID: group.id)
    }

    func configuration(_ rules: [Rule], kinds: Set<NetworkInterface.Kind>? = nil) -> RuleEngine.Configuration {
        var c = RuleEngine.Configuration(rules: rules, groups: [group], blocklists: [], appGroups: [], profile: nil, mode: .silentAllow,
                                         filterEnabled: true, allowIncomingFromLocalNetwork: true)
        c.activeInterfaceKinds = kinds
        return c
    }

    func request(_ host: String) -> ConnectionRequest { ConnectionRequest(app: app, host: host, ip: nil, port: 443) }


    @Test func theVerdictNamesTheDecidingRuleAndAllThatMatch() {
        let deny = rule(.deny, host: "ads.example"), other = rule(.allow, host: "ads.example") { $0.port = .single(443) }
        let result = RuleSimulation.run(request("ads.example"), configuration: configuration([deny, other]))
        #expect(result.verdict.matchedRuleID != nil)
        #expect(Set(result.matching.map(\.id)) == [deny.id, other.id])
    }

    @Test func aConnectionNoRuleCoversFallsToTheMode() {
        let result = RuleSimulation.run(request("quiet.example"), configuration: configuration([rule(.deny, host: "ads.example")]))
        #expect(result.verdict.matchedRuleID == nil && result.matching.isEmpty)
    }

    @Test func aServerTypedAsAnAddressIsAnAddress() {
        #expect(RuleSimulation.server(from: "93.184.216.34").ip == "93.184.216.34")
        #expect(RuleSimulation.server(from: "[2001:db8::1]").ip == "2001:db8::1")
        #expect(RuleSimulation.server(from: " Example.com ").host == "Example.com")
        #expect(RuleSimulation.server(from: "  ").host == nil)
    }


    @Test func aRuleWhileEthernetIsActiveWaitsForIt() {
        let r = rule(.deny, host: "docked.example") { $0.whileInterface = .active(.ethernet) }
        #expect(RuleSimulation.run(request("docked.example"), configuration: configuration([r], kinds: [.ethernet, .wifi])).verdict.matchedRuleID == r.id)
        #expect(RuleSimulation.run(request("docked.example"), configuration: configuration([r], kinds: [.wifi])).verdict.matchedRuleID == nil)
    }

    @Test func aRuleWhileNoVPNMatchesOnlyWithoutOne() {
        let r = rule(.deny, host: "plain.example") { $0.whileInterface = .inactive(.vpn) }
        #expect(RuleSimulation.run(request("plain.example"), configuration: configuration([r], kinds: [.wifi])).verdict.matchedRuleID == r.id)
        #expect(RuleSimulation.run(request("plain.example"), configuration: configuration([r], kinds: [.wifi, .vpn])).verdict.matchedRuleID == nil)
    }

    @Test func withoutAReadingTheConditionStaysInert() {
        let r = rule(.deny, host: "docked.example") { $0.whileInterface = .inactive(.vpn) }
        #expect(RuleSimulation.run(request("docked.example"), configuration: configuration([r], kinds: nil)).verdict.matchedRuleID == nil)
    }

    @Test func theConditionSurvivesTheFileAndOldFilesLackIt() throws {
        var condition = RuleCondition(server: .host("a.example"))
        condition.whileInterface = .inactive(.vpn)
        let data = try JSONEncoder().encode(condition)
        #expect(try JSONDecoder().decode(RuleCondition.self, from: data).whileInterface == .inactive(.vpn))
        #expect(try JSONDecoder().decode(RuleCondition.self, from: JSONEncoder().encode(RuleCondition())).whileInterface == nil)
    }

    @Test func aRuleThatWaitsForAnInterfaceDoesNotShadowOthers() {
        let waiting = rule(.deny, host: "a.example") { $0.whileInterface = .active(.ethernet) }
        let plain = rule(.allow, host: "a.example") { $0.port = .single(443) }
        #expect(!RuleAnalyzer.covers(waiting, plain))
    }

    @Test func theTitleSaysWhenTheRuleApplies() {
        let r = rule(.deny, host: "a.example") { $0.whileInterface = .active(.ethernet) }
        #expect(r.title().contains("while Ethernet is active"))
    }


    @Test func onlyPeopleAreListed() {
        #expect(LocalUsers.isPerson(id: 501, name: "anna"))
        #expect(!LocalUsers.isPerson(id: 499, name: "daemon"))
        #expect(!LocalUsers.isPerson(id: 502, name: "_spotlight"))
        #expect(!LocalUsers.isPerson(id: 65_534, name: "nobody"))
        #expect(!LocalUsers.people().contains { $0.id < ProcessOwner.firstPersonID })
    }
}

@Suite("Call tracking") struct CallTrackerTests {
    let t0 = Date(timeIntervalSince1970: 1_000_000)

    @Test func aCallStartsAfterAFewSecondsOfUse() {
        var tracker = CallTracker()
        let first = tracker.observe(inUse: true, at: t0)
        let early = tracker.observe(inUse: true, at: t0.addingTimeInterval(3))
        let started = tracker.observe(inUse: true, at: t0.addingTimeInterval(4))
        #expect(!first && !early && started && tracker.isOnCall)
    }

    @Test func aBeepIsNotACall() {
        var tracker = CallTracker()
        _ = tracker.observe(inUse: true, at: t0)
        _ = tracker.observe(inUse: false, at: t0.addingTimeInterval(2))
        _ = tracker.observe(inUse: true, at: t0.addingTimeInterval(10))
        #expect(!tracker.isOnCall)
    }

    @Test func aMutedMicrophoneDoesNotEndTheCallButALongQuietDoes() {
        var tracker = CallTracker()
        _ = tracker.observe(inUse: true, at: t0)
        _ = tracker.observe(inUse: true, at: t0.addingTimeInterval(5))
        #expect(tracker.isOnCall)
        _ = tracker.observe(inUse: false, at: t0.addingTimeInterval(10))
        _ = tracker.observe(inUse: true, at: t0.addingTimeInterval(20))
        #expect(tracker.isOnCall)
        _ = tracker.observe(inUse: false, at: t0.addingTimeInterval(30))
        let early = tracker.observe(inUse: false, at: t0.addingTimeInterval(59))
        let ended = tracker.observe(inUse: false, at: t0.addingTimeInterval(60))
        #expect(!early && ended && !tracker.isOnCall)
    }
}

@Suite("Menu bar figures and chosen moments") struct MenuBarFigureTests {
    private func decoded(_ json: String) throws -> MenuBarWidgetLayout {
        try JSONDecoder().decode(AppSettings.self, from: Data(json.utf8)).menuBarWidgets
    }

    @Test func tilesOfAnOlderVersionBecomeWidgets() throws {
        #expect(try decoded("{}") == .standard)
        #expect(try decoded(#"{"menuBarFigures":["rules"]}"#) == .standard)
        #expect(try decoded(#"{"menuBarFigures":["rules","allowed","traffic"]}"#)
            == MenuBarWidgetLayout([MenuBarWidget(.rules, .large), MenuBarWidget(.allowed), MenuBarWidget(.traffic)]))
    }

    @Test func widgetsSurviveTheSettingsFileAndUnknownOnesAreSkipped() throws {
        for layout in [MenuBarWidgetLayout([MenuBarWidget(.rate, .large), MenuBarWidget(.sent)]), MenuBarWidgetLayout([])] {
            var settings = AppSettings()
            settings.menuBarWidgets = layout
            #expect(try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings)).menuBarWidgets == layout)
        }
        let later = #"{"menuBarWidgets":{"items":[{"figure":"moon","size":"small"},{"figure":"sent","size":"large"},{"figure":"sent","size":"small"}]}}"#
        #expect(try decoded(later) == MenuBarWidgetLayout([MenuBarWidget(.sent, .large)]))
    }

    @Test func widgetsFillTheShorterColumn() {
        #expect(MenuBarWidgetLayout.standard.columns.map { $0.map(\.figure) } == [[.denied], [.traffic, .dnsEncryption]])
        #expect(MenuBarWidgetLayout([]).columns == [[], []])
    }

    @Test func widgetsAreAddedMovedResizedAndRemoved() {
        let standard = MenuBarWidgetLayout.standard
        #expect(standard.placing(.rules).items.map(\.figure) == [.denied, .traffic, .dnsEncryption, .rules])
        #expect(standard.placing(.rules, at: .denied).items.map(\.figure) == [.rules, .denied, .traffic, .dnsEncryption])
        #expect(standard.placing(.denied, at: .dnsEncryption).items.map(\.figure) == [.traffic, .dnsEncryption, .denied])
        #expect(standard.placing(.dnsEncryption, at: .denied).items.map(\.figure) == [.dnsEncryption, .denied, .traffic])
        #expect(standard.placing(.denied, at: .denied) == standard)
        #expect(standard.placing(.denied).items.last == MenuBarWidget(.denied, .large))
        #expect(standard.resizing(.denied).items[0].size == .small)
        #expect(standard.placing(.gauges).resizing(.gauges).items.last?.size == .large)
        #expect(standard.removing(.denied).unused.contains(.denied))
        #expect(!standard.unused.contains(.traffic))
    }

    @Test func appsAreRankedForAChosenMoment() {
        var ledger = TrafficLedger()
        let big = AppIdentity(name: "Big", bundleID: "t.big", path: "/b", signing: CodeSigning(kind: .unsigned))
        let small = AppIdentity(name: "Small", bundleID: "t.small", path: "/s", signing: CodeSigning(kind: .unsigned))
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        ledger.record(app: big, at: t0, bytesIn: 1_000)
        ledger.record(app: small, at: t0.addingTimeInterval(10), bytesOut: 50)
        ledger.record(app: big, at: t0.addingTimeInterval(60), bytesIn: 9_000)
        let early = ledger.topApps(between: t0, and: t0.addingTimeInterval(15))
        #expect(early.map(\.app.name) == ["Big", "Small"] && early.first?.bytesIn == 1_000)
        let late = ledger.topApps(between: t0.addingTimeInterval(65), and: t0.addingTimeInterval(55))
        #expect(late.map(\.app.name) == ["Big"] && late.first?.bytesIn == 9_000)
        #expect(ledger.topApps(between: t0.addingTimeInterval(200), and: t0.addingTimeInterval(300)).isEmpty)
    }
}

@Suite("Lookups answered at once") struct FlowReadGateTests {
    @Test func aProgramHoldsUpOnlyItself() {
        let one = FlowReadGate.Total.of(pid: -7), other = FlowReadGate.Total.of(pid: -8)
        #expect(one === FlowReadGate.Total.of(pid: -7) && one !== other)
        for _ in 0..<FlowReadGate.Total.usualLimit { one.begin() }
        let reads = OSAllocatedUnfairLock(initialState: [0, 0])
        FlowReadGate(total: one).whenThereIsRoom { reads.withLock { $0[0] += 1 } }
        FlowReadGate(total: other).whenThereIsRoom { reads.withLock { $0[1] += 1 } }
        #expect(reads.withLock { $0 } == [0, 1])
    }

    @Test func allFlowsTogetherHaveALimitToo() {
        let total = FlowReadGate.Total(limit: 3), reads = OSAllocatedUnfairLock(initialState: [0, 0])
        let gates = (0..<2).map { _ in FlowReadGate(limit: 10, total: total) }
        func ask(_ place: Int) { gates[place].whenThereIsRoom { reads.withLock { $0[place] += 1 } } }
        for _ in 0..<3 { gates[0].begin() }
        ask(0); ask(1)
        #expect(reads.withLock { $0 } == [0, 0])
        gates[0].end()
        #expect(reads.withLock { $0 } == [1, 0], "one for each that ended")
        gates[0].end(); gates[0].end()
        #expect(reads.withLock { $0 } == [1, 1])
        ask(1)
        #expect(reads.withLock { $0 } == [1, 2])
    }

    @Test func aFullFlowIsReadOnOnceThereIsRoom() {
        let gate = FlowReadGate(limit: 2, total: .init(limit: 100)), reads = OSAllocatedUnfairLock(initialState: 0)
        let read: @Sendable () -> Void = { reads.withLock { $0 += 1 } }
        gate.begin()
        gate.whenThereIsRoom(read)
        #expect(reads.withLock { $0 } == 1)
        gate.begin(); gate.begin()
        gate.whenThereIsRoom(read)
        gate.end()
        #expect(reads.withLock { $0 } == 1, "two are still out")
        gate.end()
        #expect(reads.withLock { $0 } == 2)
        gate.end()
        #expect(reads.withLock { $0 } == 2, "only once")
    }
}

@Suite("Pending DNS answers") struct PendingAnswersTests {
    @Test func theWriteSideClosesAfterTheLastAnswerOnceTheClientIsDone() {
        let answers = PendingAnswers()
        answers.begin(); answers.begin()
        #expect(!answers.finishReading())
        #expect(!answers.end())
        #expect(answers.end())
    }

    @Test func aClientStillSendingKeepsTheWriteSideOpen() {
        let answers = PendingAnswers()
        answers.begin()
        #expect(!answers.end())
        #expect(answers.finishReading())
    }
}
