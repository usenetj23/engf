import Foundation
@testable import ENGFCore

enum FilterEvent: Equatable {
    case open(FlowNumber)
    case data(FlowNumber, outbound: Bool, offset: Int, count: Int, FlowReading)
    case report(FlowNumber, closing: Bool, received: UInt64, sent: UInt64)
    case answer(FlowNumber, allow: Bool, AlertDecision.Origin?)
    case app(Bool)
    case rules(FilterRules), strict(FilterRules)
    case check(FilterRules, schedules: Bool, timed: Bool, route: Bool, pause: Bool)
    case heldTick, admissionTick
    case wait(TimeInterval)
    case proxy(Bool), proxyTakes(FlowNumber, relays: Bool), proxyDeclines(FlowNumber), proxyLetsGo(FlowNumber), route(FlowNumber)
    case enabled(Bool)
    case stop
}

struct FilterStep: Equatable {
    var event: FilterEvent
    var gap: ReferenceFilter.Gap?
    var meanwhile: FilterEvent?
}

extension ReferenceFilter {
    func apply(_ step: FilterStep) {
        reachedGap = false
        if let gap = step.gap, let meanwhile = step.meanwhile {
            during = { filter, reached in
                guard reached == gap else { return }
                filter.during = nil
                filter.reachedGap = true
                filter.apply(meanwhile)
            }
        }
        apply(step.event)
        during = nil
    }

    private func apply(_ event: FilterEvent) {
        switch event {
        case .open(let flow): handleNewFlow(flow)
        case .data(let flow, let outbound, let offset, let count, let reading): handleData(flow, outbound: outbound, offset: offset, count: count, reading)
        case .report(let flow, let closing, let received, let sent): take(report: flow, closing: closing, totalIn: received, totalOut: sent)
        case .answer(let flow, let allow, let origin): resolve(flow, allow: allow, origin: origin)
        case .app(let connected): appConnected(connected)
        case .rules(let rules): rebuild(rules)
        case .strict(let rules): enforceStrict(rules)
        case .check(let rules, let schedules, let timed, let route, let pause):
            checkSchedules(rules, schedulesMoved: schedules, timedRuleEnded: timed, routeEnded: route, pauseEnded: pause)
        case .heldTick: endDueHeld()
        case .admissionTick: dropUntakenAdmissions()
        case .wait(let seconds): now += seconds
        case .proxy(let runs): proxy(runs: runs)
        case .proxyTakes(let flow, let relays): takeVPNAdmission(flow, relays: relays)
        case .proxyDeclines(let flow): declineUnlessAdmitted(flow)
        case .proxyLetsGo(let flow): proxyLetGo(flow)
        case .route(let flow): noteRoute(flow)
        case .enabled(let on): setEnabled(on)
        case .stop: stopFilter()
        }
    }
}

extension FilterEvent {
    var isCheck: Bool { if case .check = self { true } else { false } }
    var sends: Bool { if case .data(_, outbound: true, _, _, _) = self { true } else { false } }
    var isReport: Bool { if case .report = self { true } else { false } }
    var movesRulesOrCloses: Bool {
        switch self {
        case .rules, .strict, .check, .proxy, .report(_, closing: true, _, _): true
        default: false
        }
    }
}

struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64
    init(_ seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
    mutating func one(in n: Int) -> Bool { Int.random(in: 0..<n, using: &self) == 0 }
    mutating func pick<T>(_ items: [T]) -> T { items[Int.random(in: 0..<items.count, using: &self)] }
}

struct FilterSequenceMaker {
    static let limits = ReferenceFilter.Limits(held: 3, inspected: 2, routeNotes: 2, closed: 3, tracked: 5, queries: 2, remembered: 2)

    static let calmLimits: ReferenceFilter.Limits = {
        var calm = limits
        calm.routeNotes = 1_000
        return calm
    }()
    static let roomyLimits: ReferenceFilter.Limits = {
        var roomy = calmLimits
        (roomy.tracked, roomy.inspected) = (1_000, 1_000)
        return roomy
    }()
    private static let flows = 120

    private var random: SeededGenerator
    private let interrupts: Bool
    private let avoidsKnownFaults: Bool
    private var rules = FilterRules()
    private(set) var facts: [FlowNumber: FlowFacts] = [:]
    private var opened: [FlowNumber] = []
    private var closed: Set<FlowNumber> = []
    private var moved: [FlowNumber: (inbound: Int, outbound: Int)] = [:]
    private var dropped: Set<FlowNumber> = []

    init(seed: UInt64, interrupts: Bool, avoidsKnownFaults: Bool = false) {
        (random, self.interrupts, self.avoidsKnownFaults) = (SeededGenerator(seed), interrupts, avoidsKnownFaults)
        for flow in 1...Self.flows { facts[flow] = makeFacts(flow) }
        rules = makeRules()
    }

    var firstRules: FilterRules { rules }

    private mutating func makeFacts(_ flow: FlowNumber) -> FlowFacts {
        var f = FlowFacts()
        f.transport = random.pick([.tcp, .tcp, .udp, .udp, .icmp])
        f.port = random.pick([443, 443, 53, 80])
        f.isIncoming = random.one(in: 5)
        f.hasAddress = !random.one(in: 4)
        f.hasAddressWithData = !random.one(in: 6)
        if avoidsKnownFaults, f.hasAddress { f.hasAddressWithData = true }
        f.hasName = !random.one(in: 3)
        f.isAddressUnspecified = !f.hasName && random.one(in: 3)
        (f.pid, f.peer, f.app) = (Int32.random(in: 1...2, using: &random), Int.random(in: 1...3, using: &random), Int.random(in: 1...2, using: &random))
        f.connection = flow
        f.isLoopback = random.one(in: 10)
        f.isSystemResolver = random.one(in: 2)
        return f
    }

    private mutating func makeAnswer() -> FilterRules.Answer {
        var a = FilterRules.Answer()
        a.action = random.pick([.allow, .allow, .allow, .deny, .ask, .ask])
        a.isByRule = !random.one(in: 3)
        a.requiresAllow = a.action == .ask && random.one(in: 2)
        a.isKillSwitch = random.one(in: 6)
        a.goesThroughVPN = random.one(in: 5)
        a.isNameDenied = random.one(in: 4)
        a.question = a.action == .allow ? random.pick([.none, .none, .none, .changedCode, .readSecret, .newServer]) : .none
        a.isAllowedWithoutApp = !a.requiresAllow && !random.one(in: 3)
        return a
    }

    private mutating func makeRules(_ held: Set<FlowNumber> = []) -> FilterRules {
        var next = rules
        next.generation += 1
        for flow in facts.keys.sorted() where next.answers[flow] == nil || random.one(in: 3) {
            let before = rules.answers[flow]?.goesThroughVPN
            next.answers[flow] = makeAnswer()
            next.incoming[flow] = makeAnswer()
            if avoidsKnownFaults, held.contains(flow), let before { next.answers[flow]?.goesThroughVPN = before }
        }
        next.isPaused = random.one(in: 12)
        next.onlyMonitors = random.one(in: 12)
        if next.isPaused || next.onlyMonitors {
            next.answers = next.answers.mapValues { var a = $0; (a.action, a.requiresAllow, a.isNameDenied) = (.allow, false, false); return a }
            next.incoming = next.incoming.mapValues { var a = $0; (a.action, a.requiresAllow, a.isNameDenied) = (.allow, false, false); return a }
        }
        next.isLockdown = random.one(in: 12)
        next.modeAllows = random.one(in: 2)
        next.allowUnanswered = random.one(in: 2)
        next.heldSeconds = random.pick([5, 20])
        next.readsServerNames = random.one(in: 2)
        next.inspects = random.one(in: 2)
        next.cuts = Set(facts.keys.sorted().filter { flow in
            [next.answer(flow), next.answer(flow, isIncoming: true)].allSatisfy { $0.action == .deny } && rules.answer(flow).action != .deny
        })
        rules = next
        return next
    }

    private mutating func reading() -> FlowReading {
        FlowReading(name: random.pick([.none, .found, .found, .needs(900)]), inspection: random.pick([.peek(700), .drop, .pass, .pass, .pass]),
                    isFinished: random.one(in: 2), tells: random.one(in: 3),
                    lookup: random.pick([nil, .query(id: 1, name: 1), .query(id: 2, name: 2), .query(id: 3, name: 3), .answer(id: 1, name: 1), .answer(id: 1, name: 2), .answer(id: 3, name: 3)]))
    }

    private mutating func data(_ flow: FlowNumber) -> FilterEvent {
        let (outbound, count) = (random.one(in: 2), random.pick([1, 60, 1_400, 60_000]))
        var at = moved[flow] ?? (0, 0)
        let offset = outbound ? at.outbound : at.inbound
        if outbound { at.outbound += count } else { at.inbound += count }
        moved[flow] = at
        return .data(flow, outbound: outbound, offset: offset, count: count, reading())
    }

    private mutating func report(_ flow: FlowNumber, closing: Bool) -> FilterEvent {
        let at = moved[flow] ?? (0, 0)
        if closing { closed.insert(flow) }
        return .report(flow, closing: closing, received: UInt64(at.inbound + random.pick([0, 0, 500])), sent: UInt64(at.outbound + random.pick([0, 0, 500])))
    }

    mutating func next(after filter: ReferenceFilter) -> FilterStep {
        for case .verdict(let flow, .drop) in filter.actions { dropped.insert(flow) }
        for case .resume(let flow, .drop) in filter.actions { dropped.insert(flow) }
        dropped.subtract(filter.droppedWithData)
        var step = FilterStep(event: event(filter, about: nil))
        let gaps = Self.gaps(of: step.event)
        guard interrupts, !gaps.isEmpty, random.one(in: 2) else { return step }
        step.gap = random.pick(gaps)
        let before = rules
        let subject: FlowNumber? = switch step.event {
        case .open(let flow), .data(let flow, _, _, _, _), .report(let flow, _, _, _), .answer(let flow, _, _), .route(let flow): flow
        default: filter.heldFlows.min() ?? filter.tracked.min()
        }
        let meanwhile: FilterEvent = switch (Int.random(in: 0..<8, using: &random), subject) {
        case (0...1, _): .rules(makeRules(filter.heldFlows))
        case (2, let flow?): report(flow, closing: true)
        case (3, let flow?): .answer(flow, allow: true, .user)
        case (4, let flow?) where !filter.heldFlows.contains(flow) && !dropped.contains(flow) && step.event != .open(flow): data(flow)
        case (5, _): .check(makeRules(filter.heldFlows), schedules: true, timed: false, route: false, pause: false)
        default: event(filter, about: subject)
        }
        step.meanwhile = meanwhile
        let isAnswer = if case .answer = meanwhile { true } else { false }
        if avoidsKnownFaults, step.gap == .held || step.gap == .returning || step.gap == .returned && !isAnswer || meanwhile.movesRulesOrCloses || step.event.movesRulesOrCloses || step.event.isReport || step.gap == .released || step.gap == .naming && meanwhile.sends {
            (step.gap, step.meanwhile) = (nil, nil)
            rules = before
        }
        return step
    }

    private func dependsOnProxy(_ flow: FlowNumber) -> Bool {
        [rules.answer(flow), rules.answer(flow, isIncoming: true)].contains { $0.goesThroughVPN || $0.isKillSwitch }
    }

    private static func gaps(of event: FilterEvent) -> [ReferenceFilter.Gap] {
        switch event {
        case .open: [.judging, .judged, .tracked, .held, .returning, .returned]
        case .data: [.judging, .judged, .tracked, .held, .returning, .returned, .inspected, .naming, .counted]
        case .report, .route: [.counted]
        case .answer: [.answered, .settled, .finishing, .released, .tracked]
        case .heldTick: [.due, .finishing, .released, .tracked]
        case .rules, .strict, .check, .proxy: [.cutting, .decided, .finishing, .released, .tracked]
        case .admissionTick: [.overdue]
        case .app, .wait, .proxyTakes, .proxyDeclines, .proxyLetsGo, .enabled, .stop: []
        }
    }

    private mutating func event(_ filter: ReferenceFilter, about subject: FlowNumber?) -> FilterEvent {
        let recent = opened.suffix(9)
        let some = subject ?? (recent.isEmpty ? 1 : random.pick(Array(recent)))
        let held = subject.map { [$0] } ?? filter.heldFlows.sorted()
        if !filter.hasClient, !held.isEmpty, subject == nil, random.one(in: 5) { return random.pick([.wait(12), .heldTick]) }
        switch Int.random(in: 0..<100, using: &random) {
        case 0..<16 where opened.count < Self.flows && subject == nil:
            let flow = opened.count + 1
            opened.append(flow)
            return .open(flow)
        case 16..<46 where !filter.heldFlows.contains(some) && opened.contains(some) && !closed.contains(some) && !dropped.contains(some): return data(some)
        case 46..<52 where opened.contains(some): return report(some, closing: false)
        case 52..<61 where opened.contains(some) && !(avoidsKnownFaults && (closed.contains(some) || filter.heldFlows.contains(some))): return report(some, closing: true)
        case 61..<69 where !held.isEmpty: return .answer(random.pick(held), allow: !random.one(in: 3), random.pick([.user, .alertsOff, .queueFull, nil]))
        case 69..<72: return .app(!random.one(in: 2))
        case 72..<76: return random.one(in: 8) ? .strict(makeRules(filter.heldFlows)) : .rules(makeRules(filter.heldFlows))
        case 76..<79:
            let (schedules, route, pause) = (random.one(in: 2), random.one(in: 3), random.one(in: 3))
            let timed = route || random.one(in: 3)
            return .check(schedules || timed || pause ? makeRules(filter.heldFlows) : filter.engine, schedules: schedules, timed: timed, route: route, pause: pause)
        case 79..<83: return .heldTick
        case 83..<86: return .admissionTick
        case 86..<90 where subject == nil: return .wait(random.pick([0.3, 1, 3, 12, 40]))
        case 90..<92 where !(avoidsKnownFaults && filter.heldFlows.contains(where: dependsOnProxy)): return .proxy(!random.one(in: 4))
        case 92..<94 where !(avoidsKnownFaults && filter.heldFlows.contains(some)): return .proxyTakes(some, relays: random.one(in: 2))
        case 94..<96 where !(avoidsKnownFaults && filter.heldFlows.contains(some)): return .proxyDeclines(some)
        case 96..<97: return .proxyLetsGo(some)
        case 97..<99: return .route(some)
        case 99: return .enabled(!random.one(in: 4))
        default: return .heldTick
        }
    }
}
