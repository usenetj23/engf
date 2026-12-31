import Foundation
import Testing
@testable import ENGFCore

@Suite("Cutting open connections") struct OpenFlowCutTests {
    typealias F = Fx

    private func engine(_ rules: [Rule]) -> RuleEngine { RuleEngine(.init(rules: rules, groups: [F.group])) }

    private func deny(_ lifetime: RuleLifetime) -> Rule {
        var rule = F.rule(.deny)
        rule.lifetime = lifetime
        return rule
    }

    private func cuts(_ rules: [Rule], after old: [Rule] = []) -> Bool {
        OpenFlowCut.applies(to: F.req(), new: engine(rules), old: engine(old), now: F.t0)
    }

    @Test(arguments: [RuleLifetime.untilLogout, .until(F.t0.addingTimeInterval(300))])
    func aNewTemporaryDenyCuts(lifetime: RuleLifetime) { #expect(cuts([deny(lifetime)])) }

    @Test func aLastingDenyLeavesOpenConnectionsAlone() { #expect(!cuts([deny(.forever)])) }

    @Test func withoutRulesOnlyWhatTheMacNeedsStaysOpen() {
        let strict = RuleEngine.strict(for: .init(), managed: nil), open = engine([F.rule(.allow)])
        #expect(OpenFlowCut.applies(to: F.req(), new: strict, old: open, now: F.t0))
        #expect(!OpenFlowCut.applies(to: F.req(host: nil, ip: "127.0.0.1"), new: strict, old: open, now: F.t0))
        #expect(!OpenFlowCut.applies(to: F.req(), new: RuleEngine.strict(for: .init(monitorOnly: true), managed: nil), old: open, now: F.t0))
    }

    @Test func theRuleOfALocalModelCuts() {
        var rule = deny(.forever)
        rule.notes = LocalModelLimit.mark
        #expect(cuts([rule]) && !cuts([rule], after: [rule]))
        var off = rule
        off.isEnabled = false
        #expect(cuts([rule], after: [off]))
    }

    @Test func theRuleOfALocalModelCutsWhenItComesIntoForce() {
        var rule = deny(.forever)
        rule.notes = LocalModelLimit.mark
        func configuration(_ change: (inout RuleEngine.Configuration) -> Void = { _ in }) -> RuleEngine {
            var configuration = RuleEngine.Configuration(rules: [rule], groups: [F.group], profile: F.profileAll, mode: .silentAllow)
            change(&configuration)
            return RuleEngine(configuration)
        }
        func cuts(_ new: RuleEngine, after old: RuleEngine) -> Bool { OpenFlowCut.applies(to: F.req(), new: new, old: old, now: F.t0) }
        let on = configuration()
        #expect(!cuts(on, after: on))
        #expect(cuts(on, after: configuration { $0.groups[0].isEnabled = false }))
        #expect(!cuts(configuration { $0.groups[0].isEnabled = false }, after: on))
        #expect(cuts(on, after: configuration { $0.profile?.enabledGroupIDs = [] }))
        #expect(cuts(on, after: configuration { $0.monitorOnly = true }))
        #expect(cuts(on, after: configuration { $0.pause = FilterPause(until: nil) }))
        #expect(cuts(on, after: configuration { $0.pause = FilterPause(until: F.t0) }))
        #expect(cuts(on, after: configuration { $0.rules[0].condition.port = .single(80) }))
        var allow = F.rule(.allow, app: .app(F.slack.ref()), server: .host("wss-primary.slack.com"))
        allow.isPriority = true
        #expect(!cuts(configuration { $0.rules.append(allow) }, after: configuration { $0.groups[0].isEnabled = false }))
    }

    @Test func theRuleOfALocalModelCutsWhatAnotherRuleWouldDeny() {
        var rule = deny(.forever)
        rule.notes = LocalModelLimit.mark
        let ordinary = F.rule(.deny)
        #expect(cuts([ordinary, rule].map(first), after: [ordinary]))
        var off = rule
        off.isEnabled = false
        #expect(cuts([ordinary, rule].map(first), after: [ordinary, off].map(first)))
        #expect(!cuts([ordinary, rule].map(first), after: [ordinary, rule].map(first)))
        func silent(_ rules: [Rule], call: Bool = false) -> RuleEngine {
            var configuration = RuleEngine.Configuration(rules: rules, groups: [F.group], mode: .silentDeny)
            configuration.callMode = call
            return RuleEngine(configuration)
        }
        #expect(OpenFlowCut.applies(to: F.req(), new: silent([rule]), old: silent([]), now: F.t0))
        #expect(OpenFlowCut.applies(to: F.req(), new: silent([rule], call: true), old: silent([], call: true), now: F.t0))
        #expect(!OpenFlowCut.applies(to: F.req(), new: silent([rule], call: true), old: silent([rule], call: true), now: F.t0))
    }

    private func first(_ rule: Rule) -> Rule {
        var rule = rule
        rule.isPriority = rule.notes == LocalModelLimit.mark
        return rule
    }

    private func paused(until end: Date?, _ rules: [Rule], schedules: [Schedule] = [], lockdown: Bool = false,
                        mode: OperatingMode = .silentAllow) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [F.group], mode: mode, pause: FilterPause(until: end))
        (configuration.schedules, configuration.lockdown) = (schedules, lockdown)
        return RuleEngine(configuration)
    }

    @Test func aPauseThatRanOutCutsWhatALocalModelMayNotSend() {
        var rule = deny(.forever)
        rule.notes = LocalModelLimit.mark
        let end = F.t0 + 60, engine = paused(until: end, [rule])
        #expect(!cuts(engine, from: end - 6, to: end - 1))
        #expect(cuts(engine, from: end - 1, to: end) && cuts(engine, from: end - 4, to: end + 1))
        #expect(!cuts(engine, from: end, to: end + 5) && cuts(engine, from: end - 5, to: end + 36_000))
        #expect(!cuts(engine, from: end + 5, to: end - 3_600) && cuts(engine, from: end - 3_600, to: end + 1))
        #expect(!cuts(paused(until: nil, [rule]), from: end - 5, to: end + 36_000))
        #expect(!cuts(paused(until: end, [rule], lockdown: true), from: end - 1, to: end))
        #expect(!cuts(self.engine([rule]), from: end - 1, to: end))
        var off = rule
        off.isEnabled = false
        #expect(!cuts(paused(until: end, [off]), from: end - 1, to: end))
    }

    @Test func theEndOfAPauseLeavesLastingRulesToNewConnections() {
        let end = at(20, 0)
        #expect(!endOfPauseCuts(at: end, [deny(.forever)]))
        #expect(!endOfPauseCuts(at: end, [deny(.forever)], schedules: [schedule]))
        #expect(!endOfPauseCuts(at: end, [], mode: .silentDeny, schedules: [schedule]))
        #expect(!endOfPauseCuts(at: end, [F.rule(.allow)]))
    }

    @Test func theEndOfAPauseCutsWhatATimedDenyRefuses() {
        var inSeparator = deny(.forever), ofGroup = inSeparator, ofTag = inSeparator, own = inSeparator
        inSeparator.sectionScheduleID = schedule.id
        own.scheduleID = schedule.id
        let group = AppGroup(name: "Chat", members: [F.slack.ref()], scheduleID: schedule.id, tags: ["chat"])
        ofGroup.condition.app = .group(group.id)
        ofTag.condition.app = .tag("chat")
        for rule in [switching(.allow, .deny), own, inSeparator, ofGroup, ofTag] {
            for end in [at(20, 0), at(20, 3)] {
                #expect(endOfPauseCuts(at: end, [rule], schedules: [schedule], appGroups: [group]), "\(rule) \(end)")
            }
            #expect(!endOfPauseCuts(at: at(19, 30), [rule], schedules: [schedule], appGroups: [group]), "\(rule)")
        }
        for lifetime in [RuleLifetime.untilLogout, .until(at(20, 30))] { #expect(endOfPauseCuts(at: at(20, 3), [deny(lifetime)])) }
        #expect(!endOfPauseCuts(at: at(20, 40), [deny(.until(at(20, 30)))]))
    }

    @Test func aTagIsTimedOnlyByTheGroupsWithTheProgram() {
        var rule = deny(.forever)
        rule.condition.app = .tag("chat")
        func group(_ app: AppIdentity, _ id: UUID?) -> AppGroup { AppGroup(name: "Chat", members: [app.ref()], scheduleID: id, tags: ["chat"]) }
        let app = F.req().app, other = app == F.slack ? F.node : F.slack
        for (groups, cuts) in [([group(app, nil), group(other, schedule.id)], false), ([group(app, nil), group(app, schedule.id)], false),
                               ([group(app, schedule.id), group(other, nil)], true)] {
            #expect(endOfPauseCuts(at: at(20, 3), [rule], schedules: [schedule], appGroups: groups) == cuts, "\(groups)")
        }
    }

    @Test func theEndOfAPauseCutsAProgramThatSpoiledItsSignature() {
        let group = AppGroup(name: "Chat", members: [F.slack.ref()], scheduleID: schedule.id, tags: ["chat"])
        var lasting = group
        lasting.scheduleID = nil
        for (app, isFound) in [(SpoiledSignatureRuleTests.spoiled(), true), (SpoiledSignatureRuleTests.spoiled(team: "OTHER"), false)] {
            for matcher in [AppMatcher.tag("chat"), .group(group.id)] {
                func cuts(_ group: AppGroup, at now: Date) -> Bool {
                    var rule = deny(.forever)
                    rule.condition.app = matcher
                    var c = RuleEngine.Configuration(rules: [rule], groups: [F.group], appGroups: [group], mode: .silentAllow)
                    c.schedules = [schedule]
                    let after = RuleEngine(c)
                    c.pause = FilterPause(until: nil)
                    return OpenFlowCut.applies(to: F.req(app), new: after, old: RuleEngine(c), now: now)
                }
                #expect(cuts(group, at: at(20, 3)) == isFound && !cuts(group, at: at(19, 30)) && !cuts(lasting, at: at(20, 3)), "\(matcher) \(isFound)")
            }
        }
    }

    @Test func theEndOfAPauseCutsWhatAScheduledListBlocks() throws {
        let host = try #require(F.req().host)
        let list = Blocklist(name: "List", source: .imported(path: "list.txt"), entries: [try #require(BlocklistEntry(host))])
        for end in [at(19, 30), at(20, 0), at(20, 3)] {
            #expect(endOfPauseCuts(at: end, [], schedules: [schedule], lists: [list], scheduled: true) == (end >= at(20, 0)))
            #expect(!endOfPauseCuts(at: end, [], schedules: [schedule], lists: [list]))
        }
    }

    @Test func aScheduledAllowThatClosesWithThePauseCuts() {
        var allow = F.rule(.allow)
        allow.scheduleID = schedule.id
        let engine = paused(until: at(21, 0), [allow], schedules: [schedule], mode: .silentDeny)
        #expect(cuts(engine, from: at(21, 0) - 1, to: at(21, 0)))
        #expect(!cuts(paused(until: at(21, 0), [allow], schedules: [schedule], mode: .alert), from: at(21, 0) - 1, to: at(21, 0)))
    }

    private func endOfPauseCuts(at end: Date, _ rules: [Rule], mode: OperatingMode = .silentAllow, schedules: [Schedule] = [],
                                appGroups: [AppGroup] = [], lists: [Blocklist] = [], scheduled: Bool = false) -> Bool {
        func engine(_ until: Date?, paused: Bool = true) -> RuleEngine {
            var c = RuleEngine.Configuration(rules: rules, groups: [F.group], blocklists: lists, appGroups: appGroups, mode: mode,
                                             pause: paused ? FilterPause(until: until) : nil)
            c.schedules = schedules
            if scheduled { for list in lists { c.listSchedules[list.id] = schedule.id } }
            return RuleEngine(c)
        }
        let ranOut = cuts(engine(end), from: end - 1, to: end)
        let byHand = OpenFlowCut.applies(to: F.req(), new: engine(nil, paused: false), old: engine(nil), now: end)
        let early = OpenFlowCut.applies(to: F.req(), new: engine(nil, paused: false), old: engine(end + 600), now: end)
        #expect(ranOut == byHand && early == byHand)
        #expect(!cuts(engine(end), from: end - 2, to: end - 1) && !OpenFlowCut.applies(to: F.req(), new: engine(nil), old: engine(nil), now: end))
        return ranOut
    }

    @Test func withoutRulesTheEndOfAPauseCutsAllItDenies() {
        let end = F.t0 + 60, strict = RuleEngine.strict(for: .init(pause: FilterPause(until: end)), managed: nil)
        #expect(cuts(strict, from: end - 1, to: end) && !cuts(strict, from: end - 2, to: end - 1))
    }

    @Test func otherLastingRulesDoNot() {
        let rule = deny(.forever)
        #expect(!cuts([rule], after: []) && !cuts([rule], after: [F.rule(.allow)]))
    }

    @Test func aDenyThatWasAlreadyThereCutsNothingMore() {
        let rule = deny(.untilLogout)
        #expect(!cuts([rule], after: [rule]))
    }

    @Test func anAllowTurnedIntoATemporaryDenyCuts() {
        var rule = deny(.untilLogout)
        let denied = rule
        rule.action = .allow
        #expect(cuts([denied], after: [rule]))
    }

    @Test func aTemporaryAllowOrAnUnrelatedRuleCutsNothing() {
        var allow = F.rule(.allow)
        allow.lifetime = .untilLogout
        #expect(!cuts([allow]))
        #expect(!cuts([]))
    }

    private let schedule = Schedule(name: "Block", weekdays: [], windows: [.init(start: 20 * 60, end: 21 * 60)])

    private func at(_ hour: Int, _ minute: Int) -> Date {
        Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 8, hour: hour, minute: minute))!
    }

    private func scheduled(_ rules: [Rule]) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [F.group], mode: .silentAllow)
        configuration.schedules = [schedule]
        return RuleEngine(configuration)
    }

    private func switching(_ own: RuleAction, _ during: RuleAction) -> Rule {
        var rule = F.rule(own)
        rule.scheduleID = schedule.id
        rule.scheduledAction = during
        return rule
    }

    private func cuts(_ engine: RuleEngine, from: Date, to: Date) -> Bool {
        OpenFlowCut.applies(to: F.req(), engine: engine, since: from, now: to, moved: engine.moved(since: from, now: to))
    }

    @Test func aScheduleThatStartsDenyingCuts() {
        let engine = scheduled([switching(.allow, .deny)])
        #expect(cuts(engine, from: at(19, 59), to: at(20, 0)))
        #expect(!cuts(engine, from: at(20, 0), to: at(20, 1)))
        #expect(!cuts(engine, from: at(20, 59), to: at(21, 0)))
    }

    @Test func aScheduleThatStartsDenyingWithAnotherTimeZoneCuts() throws {
        let engine = scheduled([switching(.allow, .deny)]), now = at(20, 30)
        let offset = TimeZone.current.secondsFromGMT(for: now)
        let (elsewhere, near) = (try #require(TimeZone(secondsFromGMT: offset - 3_600)), try #require(TimeZone(secondsFromGMT: offset)))
        for (zone, ends) in [(elsewhere, true), (near, false)] {
            let moved = engine.moved(since: now - 5, in: zone, now: now)
            #expect(moved.contains(.schedules) == ends)
            #expect(OpenFlowCut.applies(to: F.req(), engine: engine, since: now - 5, in: zone, now: now, moved: [.schedules]) == ends)
        }
        #expect(!OpenFlowCut.applies(to: F.req(), engine: engine, since: at(21, 30) - 5, in: elsewhere, now: at(21, 30), moved: [.schedules]))
    }

    @Test func aScheduledAllowThatEndsCutsWhereADenyIsLeft() {
        #expect(cuts(scheduled([switching(.deny, .allow)]), from: at(20, 59), to: at(21, 0)))
    }

    @Test func aScheduledAskCutsNothing() {
        #expect(!cuts(scheduled([switching(.allow, .ask)]), from: at(19, 59), to: at(20, 0)))
    }

    @Test func aTemporaryRuleRunningOutIsNotASchedule() {
        var allow = F.rule(.allow)
        allow.lifetime = .until(at(19, 30))
        #expect(!cuts(scheduled([allow, F.rule(.deny)]), from: at(19, 29), to: at(19, 31)))
    }

    @Test func afterRefusedRulesAllThatIsDeniedEnds() {
        let lasting = RuleEngine.Configuration(rules: [deny(.forever)], groups: [F.group]), refused = RuleEngine(lasting, core: nil)
        #expect(OpenFlowCut.applies(to: F.req(), new: RuleEngine(lasting), old: refused, now: F.t0) && !cuts(lasting.rules))
        #expect(!OpenFlowCut.applies(to: F.req(), new: engine([F.rule(.allow)]), old: refused, now: F.t0))
        #expect(OpenFlowCut.applies(to: F.req(), new: refused, old: engine([]), now: F.t0) && cuts(refused, from: F.t0, to: F.t0 + 5))
        #expect(!cuts(RuleEngine(.init(pause: FilterPause(until: nil)), core: nil), from: F.t0, to: F.t0 + 5))
    }

    @Test func endsWhatSwiftEnded() {
        var r = RuleCoreFixture.Seeded(state: 31), ended = 0, endedLater = 0, found = 0, seen = RuleEngine.Moved()
        let night = Schedule(name: "Night", weekdays: [], windows: [.init(start: 20 * 60, end: 21 * 60)])
        func alter(_ c: inout RuleEngine.Configuration, _ r: inout RuleCoreFixture.Seeded) {
            let place = r.pick(c.rules.count)
            switch r.pick(12) {
            case 0, 1: c.rules[place].isEnabled.toggle()
            case 2: c.rules[place].action = .deny
            case 3: c.rules[place].notes = LocalModelLimit.mark
            case 4: c.rules[place].lifetime = .untilLogout
            case 5: c.pause = nil
            case 6: c.pause = FilterPause(until: [nil, at(20, 0), at(20, 1)][r.pick(3)])
            case 7: c.lockdown.toggle()
            case 8: c.monitorOnly.toggle()
            case 9: c.profile = nil
            case 10: c.rules.append(RuleCoreFixture.closeRule(&r))
            default: c.blocklists[r.pick(3)].isEnabled.toggle()
            }
        }
        for round in 0..<400 {
            var c = RuleCoreFixture.configuration(&r, rules: 12)
            c.rules += (0..<6).map { _ in RuleCoreFixture.closeRule(&r) }
            if r.pick(2) == 0 { c.rules.append(F.rule(.deny, app: .tag("late"), group: F.group)) }
            c.schedules.append(night)
            var group = RuleCoreFixture.closedGroup
            group.scheduleID = [night.id, nil, RuleCoreFixture.closed.id][r.pick(3)]
            c.appGroups += [group, AppGroup(name: "Late too", members: [F.slack.ref()], scheduleID: r.pick(2) == 0 ? night.id : nil, tags: ["late"])]
            if r.pick(3) == 0 { c.listSchedules[c.blocklists[r.pick(3)].id] = night.id }
            if r.pick(4) == 0 { c.listGroupSchedules = [c.blocklists[r.pick(3)].id: night.id] }
            c.routingEnabled = r.pick(2) == 0
            if r.pick(2) == 0 { c.pause = FilterPause(until: [nil, at(19, 59), at(20, 0), at(20, 1)][r.pick(4)]) }
            for place in c.rules.indices {
                if r.pick(6) == 0 { c.rules[place].scheduleID = night.id }
                if r.pick(12) == 0 { c.rules[place].sectionScheduleID = night.id }
                if r.pick(12) == 0 { c.rules[place].scheduledAction = [.deny, .allow][r.pick(2)] }
                if r.pick(8) == 0 { c.rules[place].lifetime = [.untilLogout, .until(at(20, 0)), .until(at(20, 30)), .untilQuit][r.pick(4)] }
                if r.pick(8) == 0 { c.rules[place].notes = LocalModelLimit.mark }
                if r.pick(12) == 0 { c.rules[place].routeVia = .interface(name: "en7") }
            }
            var changed = c
            for _ in 0...r.pick(3) { alter(&changed, &r) }
            let old = RuleEngine(c), new = r.pick(20) == 0 ? RuleEngine.strict(for: changed, managed: nil) : RuleEngine(changed)
            let since = at(19 + r.pick(2), 59 * r.pick(2)), now = since + [1, 5, 60, 61, 3_600][r.pick(5)]
            let moved = new.moved(since: since, now: now)
            #expect(moved == ReferenceOpenFlowCut.moved(new, since: since, now: now), "\(round)")
            seen.formUnion(moved)
            func isFoundNow(_ request: ConnectionRequest) -> Bool {
                guard case .rule(let id) = new.evaluate(request, now: now, isOpen: true).source, let rule = changed.rules.first(where: { $0.id == id }),
                      case .tag(let tag) = rule.condition.app else { return false }
                return !changed.appGroups.contains { $0.tags.contains(tag) && $0.contains(request.app) }
            }
            let spoiled = [F.slack, F.safari].map { F.req(SpoiledSignatureRuleTests.spoiled($0)) }
            for request in RuleCoreFixture.closeRequests() + spoiled + RuleCoreFixture.requests(&r, count: 20) {
                let cuts = OpenFlowCut.applies(to: request, new: new, old: old, now: now)
                let cut = ReferenceOpenFlowCut.applies(to: request, new: new, old: old, now: now)
                #expect(cuts == cut || (cuts && ReferenceOpenFlowCut.isPaused(old, at: now - 1) && isFoundNow(request)), "\(round) \(request)")
                let later = OpenFlowCut.applies(to: request, engine: new, since: since, now: now, moved: moved)
                let cutLater = ReferenceOpenFlowCut.applies(to: request, engine: new, since: since, now: now)
                #expect(later == cutLater || (later && moved.contains(.pause) && isFoundNow(request)), "\(round) \(request)")
                found += cuts != cut || later != cutLater ? 1 : 0
                ended += cuts ? 1 : 0
                endedLater += later ? 1 : 0
            }
        }
        #expect(ended > 500 && endedLater > 200 && found > 0 && seen == [.schedules, .timedRule, .pause, .route], "\(ended) \(endedLater) \(found)")
    }

    @Test func savingAScheduledDenyInsideItsWindowCuts() {
        let rule = switching(.allow, .deny)
        #expect(OpenFlowCut.applies(to: F.req(), new: scheduled([rule]), old: scheduled([]), now: at(20, 30)))
        #expect(!OpenFlowCut.applies(to: F.req(), new: scheduled([rule]), old: scheduled([]), now: at(19, 30)))
    }
}
