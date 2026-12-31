import Foundation
@testable import ENGFCore

struct FilterInvariants {
    enum Breach: Hashable {
        case leftIn(String)
        case heldOutOfStep, openedTwice, closedTwice, closedUnopened, trafficOutsideConnection
        case alertClosedFirst, alertTwice, alertUnclosed, heldEndedTwice, resumedBeforePaused, heldNotEnded
        case severalVerdicts, allowedThoughDenied, waitsThoughDenied, notCut
        case openedAfterClosing
        case passedAfterItsEnd
        case allowedWhileJudged
    }

    private var isOpen: Set<Int> = [], wasOpened: Set<Int> = []
    private var alerts: Set<FlowNumber> = [], alertsClosed: Set<FlowNumber> = []
    private var paused: Set<FlowNumber> = [], resumed: Set<FlowNumber> = []
    private var closing: Set<FlowNumber> = [], ended: Set<FlowNumber> = []
    private(set) var breaches: Set<Breach> = []

    private mutating func check(_ holds: Bool, _ breach: Breach) { if !holds { breaches.insert(breach) } }

    mutating func take(_ step: FilterStep, _ actions: [FilterAction], _ filter: ReferenceFilter) {
        let events = [step.event] + (filter.reachedGap ? step.meanwhile.map { [$0] } ?? [] : [])
        for case .report(let flow, closing: true, _, _) in [step.event] { closing.insert(flow) }
        for action in actions {
            switch action {
            case .end(let flow): ended.insert(flow)
            case .verdict(let flow, let verdict), .resume(let flow, let verdict): check(!ended.contains(flow) || !verdict.passes, .passedAfterItsEnd)
            default: break
            }
            switch action {
            case .verdict(let flow, .pause):
                check(!resumed.contains(flow), .resumedBeforePaused)
                paused.insert(flow)
            case .resume(let flow, _):
                check(!resumed.contains(flow), .heldEndedTwice)
                check(paused.contains(flow), .resumedBeforePaused)
                resumed.insert(flow)
                if case .resume(_, .drop) = action { isOpen.remove(flow) }
            case .verdict(let flow, .drop): isOpen.remove(flow)
            case .tell(let message): take(message, filter)
            case .verdict, .end, .tellProxy, .learn, .acknowledge: break
            }
        }
        if filter.reachedGap, step.gap == .judging || step.gap == .judged, case .data(let flow, _, _, _, _) = step.event, step.meanwhile?.asksForVerdict == flow {
            check(actions.first { if case .verdict(flow, _) = $0 { true } else { false } } != .verdict(flow, .allow), .allowedWhileJudged)
        }
        for event in events {
            guard let flow = event.asksForVerdict else { continue }
            check(actions.filter { if case .verdict(flow, _) = $0 { true } else { false } }.count <= events.count(where: { $0.asksForVerdict == flow }), .severalVerdicts)
        }
        if let rules = events.compactMap(\.cuttingRules).last, rules == filter.engine {
            let ended = Set(actions.compactMap { if case .end(let flow) = $0 { flow } else { nil } })
            let opened = Set(actions.compactMap { if case .tell(.opened(let flow)) = $0 { flow } else { nil } })
            check(rules.cuts.intersection(filter.openFlows).intersection(filter.tracked).isSubset(of: ended.union(opened)), .notCut)
        }
        for case .report(let flow, closing: true, _, _) in events { closing.insert(flow) }
        check(isOpen.isDisjoint(with: closing), .openedAfterClosing)
        if filter.isNew { ended.subtract(closing) } else { ended.formIntersection(filter.tracked) }
        check(filter.heldCount == filter.heldFlows.count, .heldOutOfStep)
        let known = filter.known
        for (table, flows) in known where !["open", "tracked", "held", "undecided", "judging", "admitted"].contains(table) {
            check(flows.isSubset(of: filter.tracked), .leftIn(table))
        }
        check(filter.openFlows == filter.tracked, .leftIn("open"))
        check(filter.heldFlows.isDisjoint(with: filter.tracked), .leftIn("held"))
        check(known["undecided"]?.isDisjoint(with: filter.tracked.union(filter.heldFlows)) == true, .leftIn("undecided"))
        check(known["judging"]?.isSubset(of: filter.heldFlows) != false, .leftIn("judging"))
        check(known["admitted"]?.isSubset(of: filter.tracked.union(filter.heldFlows).union(known["undecided"] ?? [])) == true, .leftIn("admitted"))
        check(known["lingering"]?.isSubset(of: known["inspecting"] ?? []) == true, .leftIn("lingering"))
    }

    private mutating func take(_ message: FilterAction.Message, _ filter: ReferenceFilter) {
        switch message {
        case .opened(let flow):
            check(wasOpened.insert(flow).inserted, .openedTwice)
            isOpen.insert(flow)
        case .closed(let flow):
            check(wasOpened.contains(flow), .closedUnopened)
            check(isOpen.remove(flow) != nil, .closedTwice)
        case .traffic(let flow, _, _): check(isOpen.contains(flow), .trafficOutsideConnection)
        case .alert(let flow):
            check(!alertsClosed.contains(flow), .alertClosedFirst)
            check(alerts.insert(flow).inserted, .alertTwice)
        case .alertClosed(let flow): check(alertsClosed.insert(flow).inserted, .heldEndedTwice)
        case .blocked(let flow, _): isOpen.remove(flow)
        case .routed, .sample, .inspected, .suspect: break
        }
    }

    mutating func takeAllowed(_ step: FilterStep, _ actions: [FilterAction], _ filter: ReferenceFilter) {
        let isDenied = { (flow: FlowNumber) in filter.engine.answer(flow, isIncoming: !filter.isOutgoing(flow)).action == .deny }
        check(!filter.heldFlows.contains(where: isDenied), .waitsThoughDenied)
        guard !(filter.reachedGap && [.naming, .inspected, .counted].contains(step.gap)) else { return }
        let isOnlyLeft = filter.reachedGap && (step.gap == .tracked || step.event.isCheck || step.meanwhile?.isCheck == true)
        let ended = Set(actions.compactMap { if case .end(let flow) = $0 { flow } else { nil } })
        for case .tell(.opened(let flow)) in actions where !ended.contains(flow) {
            check(!(isOnlyLeft ? filter.engine.cuts.contains(flow) : isDenied(flow)), .allowedThoughDenied)
        }
    }

    mutating func finish(_ filter: ReferenceFilter) {
        check(alerts.subtracting(alertsClosed) == filter.heldFlows, .alertUnclosed)
        check(paused.subtracting(resumed) == filter.heldFlows, .heldNotEnded)
    }
}

private extension FilterEvent {
    var asksForVerdict: FlowNumber? {
        switch self {
        case .open(let flow), .data(let flow, _, _, _, _): flow
        default: nil
        }
    }
    var cuttingRules: FilterRules? {
        switch self {
        case .rules(let rules), .strict(let rules): rules
        case .check(let rules, let schedules, _, _, let pause): schedules || pause ? rules : nil
        default: nil
        }
    }
}
