import Foundation
import Testing
@testable import ENGFCore

@Suite("Held flows on the state of the library") struct PortedFilterHeldTests {
    enum Ending: CaseIterable {
        case userAllows, userDenies, appAllows, ruleAllows, ruleDenies, strictDenies, scheduleDenies, silence, silenceAllows, appGone, closedAndAllowed

        var passes: Bool { [.userAllows, .appAllows, .ruleAllows, .silenceAllows, .appGone].contains(self) }

        func happens(to filter: ReferenceFilter) {
            switch self {
            case .userAllows, .userDenies: filter.resolve(1, allow: self == .userAllows, origin: .user)
            case .appAllows: filter.resolve(1, allow: true, origin: .alertsOff)
            case .ruleAllows: filter.rebuild(FilterRules(generation: 1, answers: [1: .init()]))
            case .ruleDenies: filter.rebuild(denying)
            case .strictDenies: filter.enforceStrict(denying)
            case .scheduleDenies: filter.checkSchedules(denying, schedulesMoved: false, timedRuleEnded: true, routeEnded: false, pauseEnded: false)
            case .silence, .silenceAllows:
                filter.amend { $0.allowUnanswered = self == .silenceAllows }
                filter.now += 1
                filter.endDueHeld()
            case .appGone:
                filter.now -= 9
                filter.appConnected(false)
                filter.now += 10
                filter.endDueHeld()
            case .closedAndAllowed:
                filter.take(report: 1, closing: true, totalIn: 0, totalOut: 0)
                filter.resolve(1, allow: true, origin: .user)
            }
        }
    }

    private static let denying = FilterRules(generation: 1, answers: [1: .init(action: .deny)])
    private static let ways: [(FlowFacts.Transport, Int)] = [(.tcp, 443), (.udp, 443), (.udp, 53), (.icmp, 0)]
    private static let early: [ReferenceFilter.Gap?] = [.held, .returning, .returned, nil]

    private func filter(_ answer: FilterRules.Answer = .init(action: .ask), onData: Bool = false, _ way: (FlowFacts.Transport, Int) = (.tcp, 443)) -> PortedFilter {
        var facts = FlowFacts()
        (facts.transport, facts.port, facts.hasAddress) = (way.0, way.1, !onData)
        let filter = PortedFilter(FilterRules(answers: [1: answer], heldSeconds: 1)) { [facts] _ in facts }
        filter.appConnected(true)
        return filter
    }

    private func hold(_ filter: PortedFilter, onData: Bool, at gap: ReferenceFilter.Gap?, _ work: @escaping (ReferenceFilter) -> Void) {
        filter.during = { filter, reached in
            guard reached == gap else { return }
            filter.during = nil
            work(filter)
        }
        filter.handleNewFlow(1)
        if onData { filter.handleData(1, outbound: true, offset: 0, count: 9) }
        if gap == nil { work(filter) }
    }

    @Test(arguments: Ending.allCases, [false, true]) func whateverEndsTheWaitResumesOnlyAfterTheCallback(ending: Ending, onData: Bool) throws {
        for way in Self.ways {
            var expected: FlowVerdict?
            for gap in Self.early.reversed() {
                let filter = filter(onData: onData, way), label: Comment = "\(ending) \(way) \(String(describing: gap))"
                hold(filter, onData: onData, at: gap, ending.happens)
                let paused = try #require(filter.actions.firstIndex(of: .verdict(1, .pause)), label)
                let resumes = filter.actions.enumerated().compactMap { if case .resume(1, let verdict) = $1 { ($0, verdict) } else { nil } }
                #expect(resumes.count == 1 && resumes[0].0 > paused, label)
                #expect(resumes.first?.1 == expected ?? resumes.first?.1 && resumes.first?.1.passes == ending.passes, label)
                expected = resumes.first?.1
                let asked = try #require(filter.actions.firstIndex(of: .tell(.alert(1))), label), closed = filter.actions.firstIndex(of: .tell(.alertClosed(1))) ?? 0
                #expect(asked < closed && filter.heldFlows.isEmpty && filter.heldCount == 0 && filter.openFlows == (ending.passes ? [1] : []), label)
                #expect(filter.flows.sizes.judged == 0, label)
            }
        }
    }

    @Test(arguments: [ReferenceFilter.Gap.held, .returning, .returned], [false, true]) func theFirstAnswerCountsUnlessARuleDenies(gap: ReferenceFilter.Gap, onData: Bool) {
        for first in Ending.allCases where first != .closedAndAllowed {
            for second in [Ending.userAllows, .userDenies, .ruleAllows, .ruleDenies, .strictDenies, .scheduleDenies, .silence] {
                let filter = filter(onData: onData)
                hold(filter, onData: onData, at: gap) {
                    first.happens(to: $0)
                    second.happens(to: $0)
                }
                let denies = [.ruleDenies, .strictDenies, .scheduleDenies].contains(second)
                #expect(filter.openFlows == (first.passes && !denies ? [1] : []), "\(first) \(second)")
                #expect(filter.actions.count { if case .resume = $0 { true } else { false } } == 1 && filter.heldFlows.isEmpty, "\(first) \(second)")
            }
        }
    }

    @Test(arguments: [ReferenceFilter.Gap.held, .returning, .returned], [false, true]) func whatWasKeptIsNotOvertakenWhileItIsDone(gap: ReferenceFilter.Gap, onData: Bool) {
        for second in Ending.allCases where second != .closedAndAllowed {
            let filter = filter(onData: onData)
            var isKept = false
            filter.during = { filter, reached in
                if reached == gap, !isKept {
                    isKept = true
                    filter.resolve(1, allow: false, origin: .user)
                } else if reached == .finishing {
                    filter.during = nil
                    second.happens(to: filter)
                }
            }
            filter.handleNewFlow(1)
            if onData { filter.handleData(1, outbound: true, offset: 0, count: 9) }
            #expect(isKept && filter.during == nil, "\(second)")
            #expect(filter.openFlows.isEmpty && filter.heldFlows.isEmpty && filter.actions.last == .resume(1, .drop), "\(second) \(filter.actions)")
            #expect(filter.actions.contains(.tell(.blocked(1, .user))), "\(second)")
        }
    }

    @Test(arguments: [ReferenceFilter.Gap.answered, .settled, .finishing], [false, true]) func anAnswerIsNotOvertakenWhileItIsDone(gap: ReferenceFilter.Gap, onData: Bool) {
        for allow in [false, true] {
            for second in Ending.allCases where second != .closedAndAllowed {
                let filter = filter(onData: onData), label: Comment = "\(allow) \(second)"
                filter.handleNewFlow(1)
                if onData { filter.handleData(1, outbound: true, offset: 0, count: 9) }
                #expect(filter.heldFlows == [1], label)
                filter.during = { filter, reached in
                    guard reached == gap else { return }
                    filter.during = nil
                    second.happens(to: filter)
                }
                filter.resolve(1, allow: allow, origin: .user)
                let passes = allow && ![.ruleDenies, .strictDenies, .scheduleDenies].contains(second)
                #expect(filter.during == nil && filter.heldFlows.isEmpty && filter.openFlows == (passes ? [1] : []), label)
                #expect(filter.actions.count { if case .resume = $0 { true } else { false } } == 1, label)
                #expect(filter.actions.contains(.tell(.blocked(1, .user))) == !allow, label)
            }
        }
    }

    @Test(arguments: [false, true]) func aRuleDoesNotOvertakeAnAnswerItDidNotSee(onData: Bool) {
        for (allow, denies) in [(false, false), (false, true), (true, false), (true, true)] {
            for stops in [false, true] {
                let filter = filter(onData: onData), label: Comment = "\(allow) \(denies) \(stops)"
                filter.handleNewFlow(1)
                if onData { filter.handleData(1, outbound: true, offset: 0, count: 9) }
                filter.during = { filter, reached in
                    guard reached == .decided else { return }
                    filter.during = nil
                    #expect(filter.answer(1, allow: allow, origin: .user).0 == (allow ? .allow : .deny))
                    if stops { filter.stopFilter() }
                }
                filter.rebuild(denies ? Self.denying : FilterRules(generation: 1, answers: [1: .init()]))
                filter.finish(1, FlowDecision(action: allow ? .allow : .deny, reason: .user))
                let resumes = filter.actions.compactMap { if case .resume(1, let verdict) = $0 { verdict.passes } else { nil } }
                #expect(filter.during == nil && resumes == [allow && (stops || !denies)] && filter.heldFlows.isEmpty, label)
                #expect(filter.actions.contains(.tell(.blocked(1, .user))) == !allow, label)
            }
        }
    }

    @Test(arguments: [ReferenceFilter.Gap.answered, .settled, .finishing], [false, true]) func aFilterThatStopsKeepsADenialJustGiven(gap: ReferenceFilter.Gap, onData: Bool) {
        for (allow, hasReturned) in [(false, false), (false, true), (true, false), (true, true)] where hasReturned || gap != .finishing {
            let filter = filter(onData: onData)
            filter.returnsByItself = hasReturned
            filter.handleNewFlow(1)
            if onData { filter.handleData(1, outbound: true, offset: 0, count: 9) }
            filter.during = { filter, reached in
                guard reached == gap else { return }
                filter.during = nil
                filter.stopFilter()
            }
            filter.resolve(1, allow: allow, origin: .user)
            if !hasReturned { filter.returned(1) }
            let resumes = filter.actions.compactMap { if case .resume(1, let verdict) = $0 { verdict.passes } else { nil } }
            #expect(filter.during == nil && resumes == [allow] && filter.heldFlows.isEmpty, "\(allow) \(hasReturned) \(filter.actions)")
            #expect(filter.actions.contains(.tell(.blocked(1, .user))) == !allow)
        }
    }

    @Test(arguments: [ReferenceFilter.Gap.taken, .finishing], [false, true]) func aFilterThatStopsKeepsADenial(gap: ReferenceFilter.Gap, onData: Bool) {
        for allow in [false, true] {
            let filter = filter(onData: onData)
            filter.returnsByItself = false
            filter.handleNewFlow(1)
            if onData { filter.handleData(1, outbound: true, offset: 0, count: 9) }
            filter.resolve(1, allow: allow, origin: .user)
            #expect(filter.heldFlows == [1])
            filter.during = { filter, reached in
                guard reached == gap else { return }
                filter.during = nil
                filter.stopFilter()
            }
            filter.returned(1)
            let resumes = filter.actions.compactMap { if case .resume(1, let verdict) = $0 { verdict.passes } else { nil } }
            #expect(filter.during == nil && resumes == [allow] && filter.heldFlows.isEmpty, "\(allow) \(filter.actions)")
            #expect(filter.actions.contains(.tell(.blocked(1, .user))) == !allow)
        }
    }

    @Test func anAnswerThatComesTooLateLeavesNothing() {
        let filter = filter(.init(question: .newServer))
        hold(filter, onData: false, at: .returning) {
            $0.resolve(1, allow: false, origin: .user)
            $0.resolve(1, allow: true, origin: .user)
        }
        #expect(filter.openFlows.isEmpty)
        filter.handleNewFlow(1)
        #expect(filter.heldFlows == [1])
    }

    @Test func aProgramThatReadASecretIsToldOnceForEachHost() {
        let met = [1: (app: 1, peer: 1), 2: (1, 2), 3: (1, 1), 4: (2, 1), 5: (1, 3), 6: (1, 2)]
        let filter = PortedFilter(FilterRules(answers: Dictionary(uniqueKeysWithValues: met.keys.map { ($0, .init(question: .readSecret)) }))) { flow in
            var facts = FlowFacts()
            if let one = met[flow] { (facts.app, facts.peer) = one }
            return facts
        }
        for flow in 1...6 { filter.handleNewFlow(flow) }
        #expect(filter.actions.filter { if case .tell(.suspect) = $0 { true } else { false } } == [1, 2, 4, 5].map { .tell(.suspect($0)) })
    }


    @Test(arguments: [ReferenceFilter.Gap.judging, .judged], [false, true]) func rulesThatComeBeforeItIsHeldDecide(gap: ReferenceFilter.Gap, onData: Bool) {
        for ending in [Ending.ruleDenies, .strictDenies, .scheduleDenies, .ruleAllows] {
            let filter = filter(onData: onData)
            hold(filter, onData: onData, at: gap, ending.happens)
            #expect(filter.heldFlows.isEmpty && !filter.actions.contains(.tell(.alert(1))) && filter.openFlows == (ending.passes ? [1] : []), "\(ending)")
            #expect(filter.actions.contains(.tell(.blocked(1, .rules))) == !ending.passes && filter.flows.sizes.judged == 0, "\(ending)")
        }
    }

    @Test func aFlowTheNewRulesAskAboutToo() {
        let filter = filter()
        hold(filter, onData: false, at: .judged) { $0.rebuild(FilterRules(generation: 1, answers: [1: .init(action: .ask, requiresAllow: true)])) }
        #expect(filter.heldFlows == [1] && filter.actions.count { $0 == .tell(.alert(1)) } == 1)
        filter.resolve(1, allow: true, origin: .alertsOff)
        #expect(filter.openFlows.isEmpty)
    }

    @Test(arguments: [false, true]) func aFlowIsNotJudgedForEver(onData: Bool) {
        for (gap, answer) in [(ReferenceFilter.Gap.judged, RuleAction.allow), (.judged, .ask), (.finishing, .ask)] {
            let filter = filter(.init(action: answer), onData: onData)
            var rounds = 0
            filter.during = { filter, reached in
                guard reached == gap else { return }
                rounds += 1
                filter.rebuild(FilterRules(generation: rounds, answers: [1: .init(action: answer)]))
            }
            filter.handleNewFlow(1)
            if onData { filter.handleData(1, outbound: true, offset: 0, count: 9) }
            if gap == .finishing { filter.resolve(1, allow: true, origin: .user) }
            #expect(rounds == (gap == .finishing ? FilterLimits.judgements + 2 : FilterLimits.judgements), "\(gap) \(answer)")
            #expect(filter.openFlows.isEmpty && filter.heldFlows.isEmpty && filter.flows.sizes.judged == 0, "\(gap) \(answer)")
            #expect(filter.actions.last == (gap == .finishing ? .resume(1, .drop) : .verdict(1, .drop)), "\(gap) \(answer) \(String(describing: filter.actions.last))")
        }
    }


    @Test func aCallbackNobodySaidReturnedIsNotWaitedForForEver() {
        let filter = filter()
        filter.engine.heldSeconds = 120
        filter.returnsByItself = false
        filter.handleNewFlow(1)
        filter.resolve(1, allow: true, origin: .user)
        filter.now += 4.9
        filter.endDueHeld()
        #expect(filter.heldFlows == [1] && filter.openFlows.isEmpty)
        filter.now += 0.2
        filter.endDueHeld()
        #expect(filter.heldFlows.isEmpty && filter.openFlows == [1])
        _ = filter.takeActions()
        filter.returned(1)
        #expect(filter.actions.isEmpty)
    }

    @Test(arguments: [ReferenceFilter.Gap.held, .returning, .returned, nil]) func aFilterThatStopsLetsGoAfterTheCallback(gap: ReferenceFilter.Gap?) {
        for answer in [nil, true, false] {
            let filter = filter()
            hold(filter, onData: false, at: gap) {
                if let answer, gap != nil { $0.resolve(1, allow: answer, origin: .user) }
                $0.stopFilter()
            }
            let isDenied = answer == false && gap != nil
            #expect(filter.actions.last == .resume(1, isDenied ? .drop : .allow) && filter.actions.contains(.verdict(1, .pause)) && filter.heldFlows.isEmpty)
            #expect(filter.actions.contains(.tell(.alertClosed(1))) == isDenied)
        }
    }


    @Test(arguments: [true, false]) func aRecordingSaysWhenTheCallbackReturned(allow: Bool) {
        let made = filter()
        made.returnsByItself = false
        made.recorded = []
        made.rebuild(FilterRules(answers: [1: .init(action: .ask)]))
        for step in [{ $0.handleNewFlow(1) }, { $0.resolve(1, allow: allow, origin: .user) }, { $0.returned(1) }, { $0.returned(1) }] as [(PortedFilter) -> Void] {
            made.now += 1
            step(made)
        }
        #expect(made.recorded?.map(\.event.kind) == [.rebuild, .open, .answer, .returned, .returned] && made.openFlows == (allow ? [1] : []))
        #expect(made.recorded?[3].has(.finished) == true && made.recorded?[2].has(.finished) == false)
        let replay = FilterRecording(made.recorded ?? []).replay(ignoring: PortedFilter.notes, on: { PortedFilter($0, limits: $1, facts: $2) })
        #expect(replay.compared == 5 && replay.differences.isEmpty, "\(replay.differences)")
    }
}
