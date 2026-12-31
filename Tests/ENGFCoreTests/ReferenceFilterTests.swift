import Foundation
import Testing
@testable import ENGFCore

@Suite("Reference of the content filter") struct ReferenceFilterTests {
    typealias Breach = FilterInvariants.Breach

    struct Run {
        var breaches: Set<Breach> = []
        var steps: [FilterStep] = []
        var actions: [[FilterAction]] = []
        var facts: [FlowNumber: FlowFacts] = [:]
        var rules = FilterRules()
        var recording: FilterRecording?
    }

    static func run(seed: UInt64, interrupts: Bool, length: Int = 200, records: Bool = false, avoidsKnownFaults: Bool = false, isCorrected: Bool = false, isRoomy: Bool = false,
                    _ make: (FilterRules, ReferenceFilter.Limits, @escaping (FlowNumber) -> FlowFacts) -> ReferenceFilter = { ReferenceFilter($0, limits: $1, facts: $2) }) -> Run {
        var maker = FilterSequenceMaker(seed: seed, interrupts: interrupts, avoidsKnownFaults: avoidsKnownFaults)
        var run = Run(facts: maker.facts, rules: maker.firstRules)
        let facts = run.facts
        let filter = make(run.rules, isRoomy ? FilterSequenceMaker.roomyLimits : avoidsKnownFaults ? FilterSequenceMaker.calmLimits : FilterSequenceMaker.limits) { facts[$0] ?? FlowFacts() }
        filter.isCorrected = isCorrected
        if records {
            filter.recorded = []
            filter.checkSchedules(run.rules, schedulesMoved: false, timedRuleEnded: false, routeEnded: false, pauseEnded: false)
        }
        var invariants = FilterInvariants()
        for _ in 0..<length {
            let step = maker.next(after: filter)
            _ = filter.takeActions()
            if records { filter.now += 0.000_01 }
            filter.apply(step)
            run.steps.append(step)
            run.actions.append(filter.actions)
            invariants.take(step, filter.actions, filter)
            invariants.takeAllowed(step, filter.actions, filter)
        }
        invariants.finish(filter)
        run.breaches = invariants.breaches
        run.recording = filter.recorded.map(FilterRecording.init)
        return run
    }


    static func seeds(_ usual: UInt64) -> Range<UInt64> { 0..<(ProcessInfo.processInfo.environment["ENGF_FLOW_SEEDS"].flatMap(UInt64.init) ?? usual) }

    private static let alone: Set<Breach> = [.leftIn("lookups"), .leftIn("admitted"), .openedAfterClosing, .trafficOutsideConnection, .passedAfterItsEnd]
    private static let together: Set<Breach> = [.leftIn("inspecting"), .leftIn("sniffing"), .leftIn("open"), .leftIn("dropping"), .leftIn("ledger"), .resumedBeforePaused,
                                                .alertClosedFirst, .allowedThoughDenied, .waitsThoughDenied, .allowedWhileJudged]

    @Test(arguments: [false, true]) func randomSequencesBreakOnlyWhatIsKnown(interrupts: Bool) {
        let known = interrupts ? Self.alone.union(Self.together) : Self.alone
        var found: Set<Breach> = []
        for seed in 0..<600 as Range<UInt64> {
            let breaches = Self.run(seed: seed, interrupts: interrupts).breaches
            #expect(breaches.isSubset(of: known), "seed \(seed): \(breaches.subtracting(known))")
            found.formUnion(breaches)
        }
        #expect(found.isSuperset(of: interrupts ? [.allowedThoughDenied, .waitsThoughDenied, .alertClosedFirst, .resumedBeforePaused, .allowedWhileJudged] : [.trafficOutsideConnection]))
    }

    @Test func theSequencesMeetEveryLimitAndReason() {
        var verdicts: Set<String> = [], messages: Set<String> = [], reasons: [FilterReason] = [], isFull = false, evicts = false
        for seed in 0..<250 as Range<UInt64> {
            let run = Self.run(seed: seed, interrupts: false, records: true)
            for action in run.actions.joined() {
                switch action {
                case .verdict(_, let verdict): verdicts.insert(Self.name(verdict))
                case .tell(let message):
                    messages.insert(Self.name(message))
                    if case .blocked(_, let reason) = message, !reasons.contains(reason) { reasons.append(reason) }
                default: messages.insert(Self.name(action))
                }
            }
            for line in run.recording?.lines ?? [] {
                isFull = isFull || line.all(.held).contains { !$0.flag(2) }
                evicts = evicts || line.all(.tracked).contains { $0.value(1) > 0 }
            }
        }
        #expect(verdicts == ["allow", "drop", "pause", "peek", "pass"])
        #expect(messages == ["opened", "blocked", "closed", "routed", "alert", "alertClosed", "traffic", "sample", "inspected", "suspect",
                             "resume", "end", "tellProxy", "learn", "acknowledge"])
        for reason in [FilterReason.rules, .unanswered, .user, .automatic, .quit, .onlyUser, .viaVPN, .routeDown, .routingOff] {
            #expect(reasons.contains(reason), "\(reason)")
        }
        #expect(isFull && evicts)
    }

    private static func name(_ value: some Any) -> String { String("\(value)".prefix { $0 != "(" }) }

    @Test(arguments: [false, true]) func theSameStepsGiveTheSameActions(interrupts: Bool) {
        var changed = 0
        for seed in 0..<60 as Range<UInt64> {
            let run = Self.run(seed: seed, interrupts: interrupts)
            #expect(Self.actions(of: run, limits: FilterSequenceMaker.limits) == run.actions, "seed \(seed)")
            var limits = FilterSequenceMaker.limits
            limits.held += 1
            if Self.actions(of: run, limits: limits) != run.actions { changed += 1 }
        }
        #expect(changed > 0)
    }

    private static func actions(of run: Run, limits: ReferenceFilter.Limits) -> [[FilterAction]] {
        let filter = ReferenceFilter(run.rules, limits: limits) { run.facts[$0] ?? FlowFacts() }
        return run.steps.map { step in
            _ = filter.takeActions()
            filter.apply(step)
            return filter.actions
        }
    }


    @Test func aRecordingReplaysWithoutADifference() throws {
        var compared = 0
        for seed in 0..<400 as Range<UInt64> {
            let recording = try #require(Self.run(seed: seed, interrupts: false, records: true).recording)
            let result = recording.replay(limits: FilterSequenceMaker.limits)
            #expect(result.differences.isEmpty, "seed \(seed): \(result.differences.first?.description ?? "")")
            compared += result.compared
        }
        #expect(compared > 40_000)
    }

    @Test func aRecordingBeginsWithTheRulesOfTheStart() {
        let (recordings, _) = FilterRecording.read("10 0 began\n11 1 started;rules 1 0 0 0 0 1 77 0 0 0 0\n12 1 rebuild;rules 1 0 0 0 0 0 30 0 0 0 0;proxyTold\n")
        let result = recordings.first?.replay()
        #expect(recordings.first?.startsWithTheFilter == true && recordings.first?.lines.first?.first(.rules)?.value(6) == 77)
        #expect(result?.differences.first?.description == nil && result?.unknown == 0)
    }

    private static func aimed(_ answer: FilterRules.Answer, _ change: (inout FlowFacts) -> Void = { _ in }, _ steps: (ReferenceFilter) -> Void) -> (FilterRecording, [FilterAction]) {
        var facts = FlowFacts()
        change(&facts)
        let filter = ReferenceFilter(limits: FilterSequenceMaker.limits) { [facts] _ in facts }
        filter.recorded = []
        filter.appConnected(true)
        filter.rebuild(FilterRules(answers: [1: answer], inspects: answer.question == .none))
        steps(filter)
        return (FilterRecording(filter.recorded ?? []), filter.actions)
    }

    static func manyLookups() -> (FilterRecording, [FilterAction]) {
        aimed(.init()) { ($0.transport, $0.port) = (.udp, 53) } _: { filter in
            filter.handleNewFlow(1)
            for id in 1...3 as ClosedRange<UInt16> { filter.handleData(1, outbound: true, offset: 0, count: 60, FlowReading(lookup: .query(id: id, name: Int(id)))) }
            for id in [1, 2, 3, 3] as [UInt16] { filter.handleData(1, outbound: false, offset: 0, count: 60, FlowReading(lookup: .answer(id: id, name: Int(id)))) }
        }
    }

    static func droppedWhileCounted() -> (FilterRecording, [FilterAction]) {
        aimed(.init()) { filter in
            filter.handleNewFlow(1)
            filter.handleData(1, outbound: true, offset: 0, count: 60)
            filter.handleData(1, outbound: false, offset: 0, count: 60, FlowReading(inspection: .drop))
        }
    }

    static func onlyTheUserMayAllow() -> (FilterRecording, [FilterAction]) {
        aimed(.init(action: .ask)) { filter in
            filter.handleNewFlow(1)
            filter.now += 1
            filter.rebuild(FilterRules(answers: [1: .init(action: .ask, requiresAllow: true)]))
            filter.resolve(1, allow: true, origin: .alertsOff)
        }
    }

    static func relayedAndOverdue() -> (FilterRecording, [FilterAction]) {
        aimed(.init(goesThroughVPN: true)) { filter in
            filter.proxy(runs: true)
            filter.handleNewFlow(1)
            filter.amend(relayed: [1])
            filter.now += 5
            filter.dropUntakenAdmissions()
        }
    }

    static func earlyRoutes() -> (FilterRecording, [FilterAction]) {
        aimed(.init()) { filter in
            for flow in 1...3 { filter.noteRoute(flow) }
            for flow in 1...3 { filter.handleNewFlow(flow) }
        }
    }

    @Test func rareBranchesDoWhatTheyShouldAndReplay() {
        let lookups = Self.manyLookups(), dropped = Self.droppedWhileCounted(), asked = Self.onlyTheUserMayAllow(), relayed = Self.relayedAndOverdue(), routes = Self.earlyRoutes()
        #expect(lookups.1.filter { if case .learn = $0 { true } else { false } } == [.learn(name: 3, app: 1)])
        #expect(dropped.0.lines.last?.all(.kept) == [.init(kind: .kept, values: [1, 0])] && dropped.1.last == .verdict(1, .drop))
        #expect(asked.1.suffix(3) == [.tell(.alertClosed(1)), .tell(.blocked(1, .onlyUser)), .resume(1, .drop)])
        #expect(!relayed.1.contains(.end(1)) && relayed.0.lines.last?.event.kind == .admissionTick)
        #expect(routes.1.count { $0 == .tell(.routed(connection: 1)) } == 1)
        for (recording, _) in [lookups, dropped, asked, relayed, routes] {
            let differences = recording.replay(limits: FilterSequenceMaker.limits).differences
            #expect(differences.isEmpty, "\(differences)")
        }
    }

    @Test func aReplayFindsEveryLimitThatIsOffByOne() throws {
        let recordings = try (0..<60 as Range<UInt64>).map { try #require(Self.run(seed: $0, interrupts: false, records: true).recording) } + [Self.manyLookups().0, Self.earlyRoutes().0]
        for limit in [\ReferenceFilter.Limits.held, \.inspected, \.routeNotes, \.closed, \.tracked, \.queries, \.remembered] {
            var limits = FilterSequenceMaker.limits
            limits[keyPath: limit] += 1
            #expect(recordings.contains { $0.replay(limits: limits).plain > 0 }, "\(limit)")
        }
    }

    @Test func aReplayFindsAChangedLineAndTellsWhatFollowsFromARace() throws {
        let recording = try #require(Self.run(seed: 1, interrupts: false, records: true).recording)
        let index = try #require(recording.lines.firstIndex { $0.event.kind == .open && $0.has(.tracked) })
        var changed = recording
        changed.lines[index].notes.removeAll { $0.kind == .tell }
        #expect(changed.replay(limits: FilterSequenceMaker.limits).differences.map(\.line) == [index])
        changed.lines[index].notes = [.init(kind: .waits, values: []), .init(kind: .verdict, values: [FlowRecorder.peeks, 1, 1])]
        #expect(changed.replay(limits: FilterSequenceMaker.limits).plain > 1)
        changed.lines[index].took = changed.lines[index + 1].at - changed.lines[index].at + 0.001
        let raced = changed.replay(limits: FilterSequenceMaker.limits).differences
        #expect(raced.contains { $0.cause == .follows } && raced.allSatisfy { $0.cause != .plain }, "\(raced)")
    }

    @Test func aHarmlessRaceHidesNoFault() throws {
        typealias Line = FilterRecording.Line
        func told(_ kind: FlowRecorder.Told) -> (FilterRecording.Entry) -> Bool { { $0.kind == .tell && $0.value(0) == kind.rawValue } }
        let faults: [(String, (inout Line) -> Bool)] = [
            ("peek sizes", { line in
                guard let at = line.notes.firstIndex(where: { $0.kind == .verdict && $0.value(0) == FlowRecorder.peeks && $0.value(1) < 100_000 }) else { return false }
                line.notes[at].values[1] += 1
                return true
            }),
            ("kill switch in finish", { line in
                guard line.event.kind == .answer, line.first(.finished)?.flag(1) == true, let at = line.notes.firstIndex(where: { $0.kind == .unrelayed }) else { return false }
                line.notes[at].values[1] = 1
                return true
            }),
            ("suspect lost", { line in
                guard let at = line.notes.firstIndex(where: told(.suspect)) else { return false }
                line.notes.remove(at: at)
                return true
            }),
            ("wrong reason", { line in
                guard let at = line.notes.firstIndex(where: told(.blocked)) else { return false }
                line.notes[at].values[2] = line.notes[at].value(2) == 0 ? 2 : 0
                return true
            }),
            ("acknowledged", { line in
                guard let at = line.notes.firstIndex(where: { $0.kind == .acknowledged }) else { return false }
                line.notes.remove(at: at)
                return true
            })
        ]
        var met: [String: Int] = [:], limited = 0
        for seed in 0..<60 as Range<UInt64> {
            var recording = try #require(Self.run(seed: seed, interrupts: false, records: true).recording)
            guard let race = recording.lines.firstIndex(where: { $0.event.kind == .open && $0.has(.tracked) && $0.notes.count > 2 }) else { continue }
            let calm = recording
            recording.lines[race].notes.swapAt(recording.lines[race].notes.count - 1, recording.lines[race].notes.count - 2)
            recording.lines[race].took = recording.lines[race + 1].at - recording.lines[race].at + 0.000_001
            let raced = recording.replay(limits: FilterSequenceMaker.limits).differences
            #expect(raced.allSatisfy { $0.cause == .overlapped } && raced.count <= 1, "seed \(seed): \(raced)")
            var limits = FilterSequenceMaker.limits
            limits.inspected += 1
            let withRace = recording.replay(limits: limits).plain
            #expect(withRace == calm.replay(limits: limits).plain, "seed \(seed)")
            limited += withRace
            for (name, change) in faults {
                for index in recording.lines.indices.dropFirst(race + 2) {
                    var changed = recording
                    guard change(&changed.lines[index]) else { continue }
                    let plain = changed.replay(limits: FilterSequenceMaker.limits).differences.filter { $0.cause == .plain }
                    if name != "suspect lost" { #expect(plain.contains { $0.line == index }, "seed \(seed): \(name)") }
                    met[name, default: 0] += plain.isEmpty ? 0 : 1
                    break
                }
            }
        }
        #expect(limited >= 50)
        for (name, _) in faults { #expect(met[name, default: 0] > 0, "\(name)") }
    }

    @Test func aDeadlineIsReckonedByTheTimeTheFilterRead() throws {
        let filter = ReferenceFilter { _ in FlowFacts() }
        filter.recorded = []
        filter.appConnected(true)
        filter.rebuild(FilterRules(answers: [1: .init(action: .ask)], heldSeconds: 10))
        filter.now = 2_000.5
        filter.handleNewFlow(1)
        for second in 1...11 { filter.now = 2_000.4 + Double(second); filter.endDueHeld() }
        var recording = FilterRecording(filter.recorded ?? [])
        let open = try #require(recording.lines.firstIndex { $0.event.kind == .open })
        recording.lines[open].at -= 0.3
        #expect(recording.lines.last?.has(.finished) == true && recording.replay().differences.isEmpty)
        recording.lines[open].notes.removeAll { $0.kind == .clock }
        #expect(recording.replay().plain > 0)
    }

    @Test func whatWasKnownBeforeTheRecordingIsNoDifference() throws {
        var facts: [FlowNumber: FlowFacts] = [:]
        for flow in 1...4 {
            var f = FlowFacts()
            (f.connection, f.transport, f.port, f.isIncoming) = (flow, flow < 3 ? .udp : .tcp, flow < 3 ? 500 : 443, flow == 2)
            facts[flow] = f
        }
        let filter = ReferenceFilter { [facts] in facts[$0] ?? FlowFacts() }
        let rules = FilterRules(answers: [3: .init(question: .readSecret), 4: .init(question: .readSecret)], heldSeconds: 30, inspects: true)
        filter.recorded = []
        filter.rebuild(rules)
        filter.handleNewFlow(1)
        filter.handleNewFlow(3)
        filter.noteRoute(4)
        filter.recorded = []
        filter.handleNewFlow(2)
        filter.handleNewFlow(4)
        filter.checkSchedules(rules, schedulesMoved: false, timedRuleEnded: false, routeEnded: false, pauseEnded: false)
        let result = FilterRecording(filter.recorded ?? []).replay()
        #expect(result.differences.isEmpty && result.unknown == 3, "\(result)")
    }

    @Test func aLineCutShortIsCountedAndLeftOut() {
        let (recordings, unreadable) = FilterRecording.read("5 0 open 9\n\n10 0 began\n20 5 open 1 1 0 1;waits;verdict 3 1 1\n30 5 outbound 1 0 6;re\n\n10 0 began\n20 5 app 1\n")
        #expect(recordings.map(\.lines.count) == [1, 1] && unreadable == 2)
    }

    @Test func reportsTheFilterIgnoresAreLeftOut() {
        let (recordings, _) = FilterRecording.read("10 0 began\n20 5 open 1 0 0 1\n30 1 report 1 1 0 0\n40 1 report 1 2 0 0\n50 1 report 1 3 0 0\n")
        let result = recordings.first?.replay()
        #expect(result?.compared == 2 && result?.differences.isEmpty == true)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_FLOW_RECORDING"] != nil)) func aRealRecordingReplays() throws {
        let path = try #require(ProcessInfo.processInfo.environment["ENGF_FLOW_RECORDING"])
        let (recordings, unreadable) = try FilterRecording.read(String(contentsOfFile: path, encoding: .utf8))
        print("\(recordings.count) recordings, \(unreadable) lines that cannot be read")
        #expect(!recordings.isEmpty)
        let explained = Set((ProcessInfo.processInfo.environment["ENGF_FLOW_EXPLAINED"] ?? "").split(separator: ",").compactMap { Int($0) })
        for (index, recording) in recordings.enumerated() {
            for (name, result) in [("reference", recording.replay()), ("ported", recording.replay(ignoring: PortedFilter.notes, on: { PortedFilter($0, limits: $1, facts: $2) }))] {
                print("recording \(index) on \(name): \(result.compared) events, \(result.skipped) of older flows, \(result.unknown) times what it knew before")
                print("differences: \(result.plain) plain, \(result.count(.follows)) that follow from a race, \(result.count(.overlapped)) overlapped, \(result.count(.intended)) as intended")
                for difference in result.differences.sorted(by: { ($0.cause.rawValue, $0.line) < ($1.cause.rawValue, $1.line) }).prefix(50) { print(difference) }
                #expect(result.plain == 0 && result.differences.allSatisfy { $0.cause != .follows || explained.contains($0.line) })
                #expect(result.unknown == 0 || !recording.startsWithTheFilter)
            }
        }
    }


    private func filter(_ answer: FilterRules.Answer, _ change: (inout FlowFacts) -> Void = { _ in }) -> ReferenceFilter {
        var facts = FlowFacts()
        change(&facts)
        let filter = ReferenceFilter(FilterRules(answers: [1: answer])) { [facts] _ in facts }
        filter.appConnected(true)
        return filter
    }

    private let denying = FilterRules(generation: 1, answers: [1: .init(action: .deny)], cuts: [1])

    private func meanwhile(_ filter: ReferenceFilter, at gap: ReferenceFilter.Gap, _ work: @escaping (ReferenceFilter) -> Void) {
        filter.during = { filter, reached in
            guard reached == gap else { return }
            filter.during = nil
            work(filter)
        }
    }

    @Test func rulesReplacedAfterTheJudgementLeaveADeniedFlowOpen() {
        let filter = filter(.init())
        meanwhile(filter, at: .judged) { $0.rebuild(denying) }
        filter.handleNewFlow(1)
        #expect(filter.openFlows == [1] && !filter.actions.contains(.end(1)))
    }

    @Test func rulesReplacedAfterTheJudgementLeaveADeniedFlowWaiting() {
        let filter = filter(.init(action: .ask))
        meanwhile(filter, at: .judged) { $0.rebuild(denying) }
        #expect(filter.handleNewFlow(1) == .pause && filter.heldFlows == [1])
    }

    @Test func anAnswerCanOvertakeItsAlertAndThePause() throws {
        let filter = filter(.init(action: .ask))
        meanwhile(filter, at: .held) { $0.resolve(1, allow: false, origin: .user) }
        filter.handleNewFlow(1)
        let place = { (action: FilterAction) in filter.actions.firstIndex(of: action) }
        let (alert, closed) = (try #require(place(.tell(.alert(1)))), try #require(place(.tell(.alertClosed(1)))))
        let (pause, resume) = (try #require(place(.verdict(1, .pause))), try #require(place(.resume(1, .drop))))
        #expect(closed < alert && resume < pause)
    }

    @Test func aFlowClosedWhileHeldOpensLaterAndNeverCloses() {
        let filter = filter(.init(action: .ask))
        filter.handleNewFlow(1)
        filter.take(report: 1, closing: true, totalIn: 0, totalOut: 0)
        #expect(filter.heldFlows == [1])
        filter.resolve(1, allow: true, origin: .user)
        #expect(filter.actions.contains(.tell(.opened(1))) && !filter.actions.contains(.tell(.closed(connection: 1))) && filter.openFlows == [1])
    }

    @Test func aSecondClosingReportSendsTrafficAfterTheEnd() {
        let filter = filter(.init())
        filter.handleNewFlow(1)
        filter.take(report: 1, closing: true, totalIn: 10, totalOut: 0)
        _ = filter.takeActions()
        filter.take(report: 1, closing: true, totalIn: 30, totalOut: 0)
        #expect(filter.actions.contains(.tell(.traffic(connection: 1, received: 20, sent: 0))))
    }

    @Test func aLookupTheProxyDidNotTakeLeavesItsEntry() {
        let filter = filter(.init(goesThroughVPN: true)) { $0.transport = .udp; $0.port = 53 }
        filter.proxy(runs: true)
        filter.handleNewFlow(1)
        filter.now += 5
        filter.dropUntakenAdmissions()
        #expect(filter.handleData(1, outbound: true, offset: 0, count: 60) == .drop)
        #expect(filter.tracked.isEmpty && filter.known["lookups"] == [1])
    }

    @Test func aFlowThatClosesWhileItIsLetThroughLeavesItsEntry() {
        let filter = filter(.init())
        var rules = filter.engine
        rules.inspects = true
        filter.rebuild(rules)
        meanwhile(filter, at: .tracked) { $0.take(report: 1, closing: true, totalIn: 0, totalOut: 0) }
        filter.handleNewFlow(1)
        #expect(filter.tracked.isEmpty && filter.known["inspecting"] == [1])
    }

    @Test func aFlowDeniedAfterItWasAdmittedKeepsItsAdmission() {
        let filter = filter(.init(action: .ask, goesThroughVPN: true, isAllowedWithoutApp: false))
        filter.proxy(runs: true)
        filter.appConnected(false)
        #expect(filter.handleNewFlow(1) == .drop && filter.known["admitted"] == [1])
    }

    @Test func aLookupAllowedAfterItWasHeldTeachesNoName() {
        let filter = filter(.init(action: .ask)) { $0.transport = .udp; $0.port = 53 }
        filter.handleNewFlow(1)
        filter.resolve(1, allow: true, origin: .user)
        #expect(filter.openFlows == [1] && filter.known["lookups"] == [])
    }

    @Test func theOtherDirectionOfADroppedFlowIsAllowed() {
        let filter = filter(.init())
        var rules = filter.engine
        rules.inspects = true
        filter.rebuild(rules)
        filter.handleNewFlow(1)
        #expect(filter.handleData(1, outbound: true, offset: 0, count: 60, FlowReading(inspection: .drop)) == .drop)
        #expect(filter.handleData(1, outbound: false, offset: 0, count: 60) == .allow)
    }
}
