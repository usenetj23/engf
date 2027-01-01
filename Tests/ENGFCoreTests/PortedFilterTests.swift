import Foundation
import Testing
@testable import ENGFCore

@Suite("Content filter on the state of the library") struct PortedFilterTests {
    typealias Breach = FilterInvariants.Breach

    private static func checkLeftovers(_ filter: PortedFilter, _ label: String) {
        #expect(filter.flows.sizes.judged <= filter.heldFlows.count, "\(label)")
        #expect(filter.flows.sizes.talks <= filter.flows.sizes.open, "\(label)")
        #expect(filter.flows.kept <= filter.flows.sizes.open + FilterSequenceMaker.limits.closed + 1, "\(label)")
    }

    private static func inOrder(_ actions: [FilterAction]) -> [FilterAction] {
        var actions = actions
        for index in actions.indices.dropFirst() {
            if case .end(let flow) = actions[index], actions[index - 1] == .tell(.closed(connection: flow)) { actions.swapAt(index, index - 1) }
        }
        return actions
    }

    @Test(arguments: [false, true]) func withoutTheKnownFaultsEveryActionIsTheSame(interrupts: Bool) {
        var steps = 0
        let seeds = ReferenceFilterTests.seeds(500)
        for seed in seeds {
            let run = ReferenceFilterTests.run(seed: seed, interrupts: interrupts, avoidsKnownFaults: true, isCorrected: true)
            let filter = PortedFilter(run.rules, limits: FilterSequenceMaker.calmLimits) { run.facts[$0] ?? FlowFacts() }
            for (index, step) in run.steps.enumerated() {
                _ = filter.takeActions()
                filter.apply(step)
                guard Self.inOrder(filter.actions) == Self.inOrder(run.actions[index]) else {
                    Issue.record("seed \(seed) step \(index): \(run.actions[index]), now \(filter.actions) in \(step)")
                    break
                }
                steps += 1
            }
            Self.checkLeftovers(filter, "seed \(seed)")
        }
        #expect(steps == seeds.count * 200)
    }

    @Test func aRecordingOfTheReferenceReplays() throws {
        for seed in 0..<200 as Range<UInt64> {
            let recording = try #require(ReferenceFilterTests.run(seed: seed, interrupts: false, records: true, avoidsKnownFaults: true, isCorrected: true).recording)
            let result = recording.replay(limits: FilterSequenceMaker.calmLimits, ignoring: PortedFilter.notes, on: { PortedFilter($0, limits: $1, facts: $2) })
            #expect(result.differences.isEmpty, "seed \(seed): \(result.differences.first?.description ?? "")")
        }
    }

    @Test func dataAfterACutIsAnIntendedDifferenceOfAReplay() throws {
        var intended = 0
        for seed in 0..<100 as Range<UInt64> {
            let recording = try #require(ReferenceFilterTests.run(seed: seed, interrupts: false, records: true, avoidsKnownFaults: true, isRoomy: true).recording)
            let result = recording.replay(limits: FilterSequenceMaker.roomyLimits, ignoring: PortedFilter.notes, on: { PortedFilter($0, limits: $1, facts: $2) })
            intended += result.differences.count {
                $0.cause == .intended && [.inbound, .outbound].contains($0.kind) && $0.replayed.contains("drop") && !$0.recorded.contains("drop")
            }
            #expect(result.plain == 0 && result.count(.overlapped) == 0, "seed \(seed): \(result.differences.first { $0.cause == .plain }?.description ?? "")")
            #expect(result.count(.follows) == 0, "seed \(seed)")
            #expect(recording.replay(limits: FilterSequenceMaker.roomyLimits).differences.isEmpty)
        }
        #expect(intended > 50)
    }

    private static let left: Set<Breach> = []

    @Test(arguments: [false, true]) func randomSequencesKeepWhatTheReferenceBreaks(interrupts: Bool) {
        for seed in ReferenceFilterTests.seeds(600) {
            var filter: PortedFilter?
            let breaches = ReferenceFilterTests.run(seed: seed, interrupts: interrupts) {
                let ported = PortedFilter($0, limits: $1, facts: $2)
                filter = ported
                return ported
            }.breaches
            #expect(breaches.isSubset(of: interrupts ? Self.left : []), "seed \(seed): \(breaches)")
            if let filter { Self.checkLeftovers(filter, "seed \(seed)") }
        }
    }


    private func filter(_ answer: FilterRules.Answer, inspects: Bool = false, _ change: (inout FlowFacts) -> Void = { _ in }) -> PortedFilter {
        var facts = FlowFacts()
        change(&facts)
        let filter = PortedFilter(FilterRules(answers: [1: answer], inspects: inspects)) { [facts] _ in facts }
        filter.appConnected(true)
        return filter
    }

    private let denying = FilterRules(generation: 1, answers: [1: .init(action: .deny)], cuts: [1])

    @Test(arguments: [0, 1, 2, 3]) func afterADropTheOtherDirectionIsRefused(way: Int) {
        let ways: [(FilterRules.Answer, inspects: Bool, FlowReading)] = [
            (.init(action: .deny), false, FlowReading()), (.init(), true, FlowReading(inspection: .drop)),
            (.init(isNameDenied: true), false, FlowReading(name: .found)), (.init(goesThroughVPN: true), false, FlowReading())
        ]
        let (answer, inspects, reading) = ways[way]
        let filter = filter(answer, inspects: inspects) {
            $0.hasAddress = way != 0
            if way == 2 { ($0.transport, $0.port, $0.hasName) = (.tcp, 443, false) }
            if way == 3 { $0.transport = .udp }
        }
        filter.engine.readsServerNames = true
        if way == 3 { filter.proxy(runs: true) }
        #expect(filter.handleNewFlow(1) != .drop)
        if way == 3 {
            filter.now += 2
            #expect(filter.takeOverdue() == [1])
        }
        #expect(filter.handleData(1, outbound: true, offset: 0, count: 9, reading) == .drop)
        #expect(filter.handleData(1, outbound: false, offset: 0, count: 9) == .drop && filter.handleData(1, outbound: true, offset: 9, count: 9) == .drop)
        #expect(filter.filled.isEmpty)
        #expect(filter.actions.count { $0 == .tell(.closed(connection: 1)) } <= 1)
    }

    @Test(arguments: [false, true]) func aHeldLookupTeachesItsNames(pausedOnData: Bool) {
        let filter = filter(.init(action: .ask)) { ($0.transport, $0.port, $0.hasAddress) = (.udp, 53, !pausedOnData) }
        let query = FlowReading(lookup: .query(id: 7, name: 4))
        filter.handleNewFlow(1)
        if pausedOnData { #expect(filter.handleData(1, outbound: true, offset: 0, count: 30, query) == .pause) }
        filter.resolve(1, allow: true, origin: .user)
        #expect(filter.actions.last == .resume(1, pausedOnData ? .pass(30, peek: .max) : .peek(inbound: .max, outbound: .max)))
        if !pausedOnData { filter.handleData(1, outbound: true, offset: 0, count: 30, query) }
        #expect(filter.handleData(1, outbound: false, offset: 0, count: 90, FlowReading(lookup: .answer(id: 7, name: 4))) == .pass(90, peek: .max))
        #expect(filter.actions.contains { if case .learn(name: 4, _) = $0 { true } else { false } })
    }

    @Test(arguments: [true, false], [FlowFacts.Transport.tcp, .udp]) func theOtherDirectionStaysWatchedWhileAFlowIsJudged(outboundFirst: Bool, transport: FlowFacts.Transport) {
        for gap in [ReferenceFilter.Gap.judging, .judged] {
            for (answer, inspects, port) in [(FilterRules.Answer(action: .deny), false, 443), (.init(), false, 443), (.init(), true, 443), (.init(), true, 53), (.init(goesThroughVPN: true), false, 443)] {
                let filter = filter(answer, inspects: inspects) { ($0.transport, $0.port, $0.hasAddress) = (transport, port, false) }
                filter.proxy(runs: answer.goesThroughVPN)
                filter.handleNewFlow(1)
                meanwhile(filter, at: gap) { $0.handleData(1, outbound: !outboundFirst, offset: 0, count: 7) }
                let first = filter.handleData(1, outbound: outboundFirst, offset: 0, count: 9)
                let (label, isLookup): (Comment, Bool) = ("\(gap) \(port) \(answer)", transport == .udp && port == 53)
                #expect(filter.actions.first { if case .verdict(1, .pass) = $0 { true } else { false } } == .verdict(1, .pass(7, peek: 1)), label)
                #expect(filter.known["judging"] == [] && (first == .drop) == (answer.action == .deny), label)
                let next = filter.handleData(1, outbound: !outboundFirst, offset: 7, count: 5)
                switch (answer.action, isLookup) {
                case (.deny, _): #expect(next == .drop, label)
                case (_, true): #expect(next == .pass(5, peek: .max), label)
                case _ where answer.goesThroughVPN: #expect(next == .pass(5, peek: 1), label)
                case _ where inspects: #expect(next != .allow && filter.known["inspecting"] == [1], label)
                default: #expect(next == .allow, label)
                }
            }
        }
    }

    @Test(arguments: [true, false]) func theOtherDirectionStaysWatchedUntilAnAlertIsAnswered(allow: Bool) {
        for closes in [false, true] {
            let filter = filter(.init(action: .ask)) { ($0.transport, $0.hasAddress) = (.udp, false) }
            filter.handleNewFlow(1)
            #expect(filter.handleData(1, outbound: true, offset: 0, count: 9) == .pause && filter.known["judging"] == [1])
            #expect(filter.handleData(1, outbound: false, offset: 0, count: 7) == .pass(7, peek: 1))
            if closes { filter.take(report: 1, closing: true, totalIn: 7, totalOut: 9) }
            #expect(filter.known["judging"] == (closes ? [] : [1]))
            filter.resolve(1, allow: allow, origin: .user)
            #expect(filter.known["judging"] == [] && filter.flows.sizes.read == 0)
            if !closes { #expect(filter.handleData(1, outbound: false, offset: 7, count: 7) == (allow ? .allow : .drop)) }
        }
    }

    @Test(arguments: [true, false]) func aFlowThatNeverHasAnAddressIsJudgedByTheRules(modeAllows: Bool) {
        for action in [FilterRules.Answer(action: .deny), .init(action: .ask)] {
            let filter = filter(action) { ($0.hasAddress, $0.hasName, $0.isAddressUnspecified) = (false, false, true) }
            filter.engine.modeAllows = modeAllows
            filter.handleNewFlow(1)
            let verdict = filter.handleData(1, outbound: false, offset: 0, count: 9)
            #expect(verdict == (action.action == .deny ? .drop : .pause))
        }
    }

    @Test func aFlowThatClosesWhileItsNameIsReadLeavesNothing() {
        let filter = filter(.init()) { ($0.transport, $0.port, $0.hasName) = (.tcp, 443, false) }
        filter.engine.readsServerNames = true
        filter.handleNewFlow(1)
        #expect(filter.known["sniffing"] == [1])
        meanwhile(filter, at: .naming) { $0.take(report: 1, closing: true, totalIn: 0, totalOut: 5) }
        #expect(filter.handleData(1, outbound: true, offset: 0, count: 5, FlowReading(name: .needs(900))) == .drop)
        #expect(filter.filled.isEmpty && filter.flows.keptReadings == 0)
    }

    private func meanwhile(_ filter: PortedFilter, at gap: ReferenceFilter.Gap, _ work: @escaping (ReferenceFilter) -> Void) {
        filter.during = { filter, reached in
            guard reached == gap else { return }
            filter.during = nil
            work(filter)
        }
    }

    @Test(arguments: [ReferenceFilter.Gap.judging, .judged]) func rulesReplacedDuringTheJudgementDecide(gap: ReferenceFilter.Gap) {
        let filter = filter(.init())
        meanwhile(filter, at: gap) { $0.rebuild(denying) }
        #expect(filter.handleNewFlow(1) == .drop && filter.openFlows.isEmpty)
        #expect(!filter.actions.contains(.tell(.opened(1))) && filter.actions.contains(.tell(.blocked(1, .rules))))
    }

    @Test func aScheduleThatOpensDuringTheJudgementDecides() {
        let filter = filter(.init())
        meanwhile(filter, at: .judged) { $0.checkSchedules(denying, schedulesMoved: true, timedRuleEnded: false, routeEnded: false, pauseEnded: false) }
        #expect(filter.handleNewFlow(1) == .drop && filter.openFlows.isEmpty)
    }

    @Test func aFlowJudgedAgainIsAdmittedAnew() {
        let filter = filter(.init(goesThroughVPN: true))
        filter.proxy(runs: true)
        meanwhile(filter, at: .judged) { $0.rebuild(FilterRules(generation: 1)) }
        #expect(filter.handleNewFlow(1) != .drop && filter.openFlows == [1] && filter.known["admitted"] == [])
    }

    @Test func anAnswerOfTheAppDoesNotOutliveTheRuleThatAsks() {
        let asking = FilterRules(generation: 1, answers: [1: .init(action: .ask, requiresAllow: true)])
        for (origin, reason) in [(AlertDecision.Origin.alertsOff, FilterReason.onlyUser), (.user, nil)] {
            let filter = filter(.init(action: .ask))
            filter.handleNewFlow(1)
            meanwhile(filter, at: .finishing) { $0.rebuild(asking) }
            filter.resolve(1, allow: true, origin: origin)
            #expect(filter.openFlows == (reason == nil ? [1] : []) && filter.heldFlows.isEmpty)
            if let reason { #expect(filter.actions.contains(.tell(.blocked(1, reason)))) }
        }
    }

    @Test func aFlowClosedWhileHeldKeepsItsQuestionAndEndsWithTheAnswer() {
        let filter = filter(.init(action: .ask))
        filter.handleNewFlow(1)
        filter.take(report: 1, closing: true, totalIn: 0, totalOut: 0)
        #expect(filter.heldFlows == [1])
        _ = filter.takeActions()
        filter.resolve(1, allow: true, origin: .user)
        #expect(filter.actions == [.tell(.alertClosed(1)), .tell(.opened(1)), .tell(.closed(connection: 1)), .resume(1, .drop)])
        #expect(filter.openFlows.isEmpty && filter.flows.kept == 0 && filter.filled == [])
    }

    @Test func aSecondClosingReportCountsForTheProgramOnly() {
        let filter = filter(.init())
        filter.handleNewFlow(1)
        filter.take(report: 1, closing: true, totalIn: 10, totalOut: 0)
        _ = filter.takeActions()
        filter.take(report: 1, closing: true, totalIn: 30, totalOut: 0)
        #expect(filter.actions == [.tell(.sample(app: 1, received: 20, sent: 0))])
    }

    @Test func aLookupTheProxyDidNotTakeLeavesNothing() {
        let filter = filter(.init(goesThroughVPN: true)) { $0.transport = .udp; $0.port = 53 }
        filter.proxy(runs: true)
        filter.handleNewFlow(1)
        filter.now += 5
        filter.dropUntakenAdmissions()
        #expect(filter.handleData(1, outbound: true, offset: 0, count: 60) == .drop)
        #expect(filter.filled == ["open", "tracked"] && filter.handleData(1, outbound: false, offset: 0, count: 60) == .drop)
        filter.take(report: 1, closing: true, totalIn: 0, totalOut: 0)
        #expect(filter.filled == [])
    }

    @Test(arguments: [false, true]) func aHeldFlowWhoseProxyStoppedIsJudgedWithoutIt(isKillSwitch: Bool) {
        let filter = filter(.init(action: .ask, goesThroughVPN: true, isKillSwitch: isKillSwitch))
        filter.proxy(runs: true)
        #expect(filter.handleNewFlow(1) == .pause && filter.known["admitted"] == [1])
        filter.proxy(runs: false)
        let later = FilterRules(generation: 1, answers: [1: .init(goesThroughVPN: true, isKillSwitch: isKillSwitch)])
        filter.engine = later
        filter.resolve(1, allow: true, origin: .user)
        let new = filter.handleNewFlow(2)
        #expect(filter.known["admitted"] == [] && filter.heldFlows.isEmpty)
        if isKillSwitch {
            #expect(filter.actions.contains(.tell(.blocked(1, .routingOff))) && filter.actions.contains(.resume(1, .drop)) && filter.openFlows.isDisjoint(with: [1]))
        } else {
            #expect(filter.actions.contains(.resume(1, new)) && new.passes && filter.openFlows == [1, 2])
        }
    }


    enum Change: CaseIterable { case cutsOpenFlows, cutsUnroutedFlows, isAnotherEngine }

    @Test(arguments: Change.allCases) func eachWayTheRulesChangeAloneHasTheFlowJudgedAgain(change: Change) {
        let filter = filter(.init())
        filter.proxy(runs: true)
        var judgements = 0, isDone = false
        filter.during = { filter, gap in
            if gap == .judging { judgements += 1 }
            guard gap == .judged, !isDone else { return }
            isDone = true
            var later = self.denying
            switch change {
            case .cutsOpenFlows: filter.checkSchedules(later, schedulesMoved: true, timedRuleEnded: false, routeEnded: false, pauseEnded: false)
            case .cutsUnroutedFlows:
                later.answers[2] = .init(isKillSwitch: true)
                #expect(later.hasRelayRules)
                filter.checkSchedules(later, schedulesMoved: false, timedRuleEnded: false, routeEnded: true, pauseEnded: false)
            case .isAnotherEngine: filter.engine = later
            }
        }
        #expect(filter.handleNewFlow(1) == .drop && judgements == 2 && filter.openFlows.isEmpty && !filter.actions.contains(.tell(.opened(1))))
    }


    private static let kinds: [(FlowFacts.Transport, Int)] = [(.tcp, 443), (.udp, 443), (.udp, 53), (.icmp, 0)]

    @Test(arguments: [false, true], [false, true]) func aFlowCutBeforeItsVerdictIsRefusedFromThenOn(inspects: Bool, closes: Bool) {
        for (transport, port) in Self.kinds {
            for way in 0..<4 {
                let filter = filter(.init(action: way < 2 ? .allow : .ask), inspects: inspects) { ($0.transport, $0.port, $0.hasAddress) = (transport, port, way % 2 == 0) }
                if way >= 2 { _ = way == 2 ? filter.handleNewFlow(1) : { filter.handleNewFlow(1); return filter.handleData(1, outbound: true, offset: 0, count: 9) }() }
                meanwhile(filter, at: .tracked) {
                    $0.rebuild(FilterRules(generation: 1, answers: [1: .init(action: .deny)], cuts: [1], inspects: inspects))
                    if closes { $0.take(report: 1, closing: true, totalIn: 0, totalOut: 0) }
                }
                switch way {
                case 0: filter.handleNewFlow(1)
                case 1: filter.handleNewFlow(1); filter.handleData(1, outbound: true, offset: 0, count: 9)
                default: filter.resolve(1, allow: true, origin: .user)
                }
                let label: Comment = "\(transport) \(port) \(way)"
                #expect(filter.actions.last == (way < 2 ? .verdict(1, .drop) : .resume(1, .drop)), label)
                #expect(filter.handleData(1, outbound: false, offset: 0, count: 9) == .drop && filter.handleData(1, outbound: true, offset: 9, count: 9) == .drop, label)
                #expect(filter.actions.count { $0 == .tell(.closed(connection: 1)) } == 1 && filter.filled.filter { $0 != "ledger" } == (closes ? [] : ["open", "tracked"]), label)
            }
        }
    }

    @Test func aFlowClosedBeforeItsVerdictIsRefused() {
        for (transport, port) in Self.kinds {
            for hasAddress in [true, false] {
                let filter = filter(.init()) { ($0.transport, $0.port, $0.hasAddress) = (transport, port, hasAddress) }
                meanwhile(filter, at: .tracked) { $0.take(report: 1, closing: true, totalIn: 0, totalOut: 0) }
                let first = filter.handleNewFlow(1)
                #expect((hasAddress ? first : filter.handleData(1, outbound: true, offset: 0, count: 9)) == .drop, "\(transport) \(port)")
                #expect(filter.filled == [])
            }
        }
    }

    @Test func aFlowJudgedManyTimesIsNeverLetThroughForThat() {
        let filter = filter(.init())
        var judgements = 0
        filter.during = { filter, gap in
            guard gap == .judged else { return }
            judgements += 1
            if judgements < 30 { filter.engine = FilterRules(generation: judgements) } else if judgements == 30 { filter.engine = self.denying }
        }
        #expect(filter.handleNewFlow(1) == .drop && judgements == 31 && filter.openFlows.isEmpty)
    }

    @Test(arguments: [ReferenceFilter.Gap.counted, .inspected]) func aFlowCutWhileItsDataIsReadIsRefused(gap: ReferenceFilter.Gap) {
        for (transport, port) in Self.kinds where gap == .inspected || transport == .tcp {
            let filter = filter(.init(), inspects: gap == .inspected) { ($0.transport, $0.port) = (transport, port) }
            filter.handleNewFlow(1)
            guard gap == .counted || filter.known["inspecting"] == [1] else { continue }
            meanwhile(filter, at: gap) { $0.rebuild(denying) }
            #expect(filter.handleData(1, outbound: true, offset: 0, count: 9, FlowReading(isFinished: true)) == .drop, "\(transport) \(port)")
            #expect(filter.handleData(1, outbound: false, offset: 0, count: 9) == .drop && filter.filled.filter { $0 != "ledger" } == ["open", "tracked"])
        }
    }

    @Test func aCutFlowThatMakesRoomStaysRefused() {
        let filter = PortedFilter(FilterRules(answers: [:]), limits: .init(tracked: 2)) { _ in FlowFacts() }
        for flow in 1...2 { filter.handleNewFlow(flow) }
        filter.rebuild(FilterRules(generation: 1, answers: [1: .init(action: .deny)], cuts: [1]))
        filter.handleNewFlow(3)
        #expect(filter.openFlows == [2, 3])
        #expect(filter.handleData(1, outbound: true, offset: 0, count: 9) == .drop && filter.handleData(1, outbound: false, offset: 0, count: 9) == .drop)
        #expect(filter.handleData(2, outbound: true, offset: 0, count: 9) != .drop)
    }

    @Test func aFlowClosedBeforeItWaitsForItsAddressIsNotWaitedFor() {
        let filter = filter(.init(action: .ask)) { ($0.hasName, $0.isAddressUnspecified) = (false, true) }
        meanwhile(filter, at: .judged) { $0.take(report: 1, closing: true, totalIn: 0, totalOut: 0) }
        #expect(filter.handleNewFlow(1) == .drop && filter.filled == [] && filter.flows.sizes.judged == 0)
    }

    @Test(arguments: [true, false], [FlowFacts.Transport.tcp, .udp]) func aFlowThatClosesWhileItIsLetThroughLeavesNothing(inspects: Bool, transport: FlowFacts.Transport) {
        let filter = filter(.init(), inspects: inspects) { ($0.transport, $0.port) = (transport, transport == .udp ? 53 : 443) }
        meanwhile(filter, at: .tracked) { $0.take(report: 1, closing: true, totalIn: 0, totalOut: 0) }
        filter.handleNewFlow(1)
        #expect(filter.filled == [])
    }

    @Test func aFlowDeniedAfterItWasAdmittedKeepsNoAdmission() {
        let filter = filter(.init(action: .ask, goesThroughVPN: true, isAllowedWithoutApp: false))
        filter.proxy(runs: true)
        filter.appConnected(false)
        #expect(filter.handleNewFlow(1) == .drop && filter.known["admitted"] == [])
    }
}
