import Foundation
import Testing
@testable import ENGFCore

@Suite("Edits the settings lock lets through") struct RuleTighteningTests {
    private let group = UUID()
    private let id = UUID()
    private let created = Date(timeIntervalSince1970: 1_800_000_000)

    private func rule(_ action: RuleAction, enabled: Bool = true, priority: Bool = false, lifetime: RuleLifetime = .forever) -> Rule {
        Rule(id: id, action: action, condition: RuleCondition(server: .host("chat.example"), port: .single(443)), isEnabled: enabled,
             createdAt: created, lifetime: lifetime, groupID: group, isPriority: priority)
    }

    @Test func oneRuleForEachIDTheStricterOne() {
        let now = created.addingTimeInterval(-60), end = created.addingTimeInterval(60)
        let order = [rule(.allow), rule(.deny, enabled: false), rule(.ask), rule(.deny, lifetime: .untilQuit), rule(.deny, lifetime: .until(created)),
                     rule(.deny, lifetime: .until(end)), rule(.deny)]
        let other = Rule(action: .allow, condition: RuleCondition(), groupID: group)
        for (place, stricter) in order.enumerated() {
            for weaker in order[..<place] where !(weaker.lifetime == .untilQuit && stricter.lifetime != .forever) {
                #expect(RuleTightening.withoutDoubles([weaker, other, stricter], now: now) == [stricter, other])
                #expect(RuleTightening.withoutDoubles([stricter, other, weaker], now: now) == [stricter, other])
            }
        }
        let over = rule(.deny, lifetime: .until(now))
        #expect(RuleTightening.withoutDoubles([over, rule(.ask)], now: now) == [rule(.ask)])
        #expect(RuleTightening.withoutDoubles([rule(.allow), over], now: now) == [over])
        var twin = rule(.deny)
        twin.name = "second"
        #expect(RuleTightening.withoutDoubles([rule(.deny), twin], now: now) == [rule(.deny)])
    }

    @Test(arguments: [(RuleAction.allow, RuleAction.ask), (.allow, .deny), (.ask, .deny)])
    func aStricterActionTightens(from: RuleAction, to: RuleAction) {
        var edited = rule(from)
        edited.action = to
        #expect(RuleTightening.onlyTightens(rule(from), to: edited))
        #expect(!RuleTightening.onlyTightens(edited, to: rule(from)), "the way back loosens")
    }

    @Test func passIsNeverStricter() {
        var edited = rule(.pass)
        edited.action = .deny
        #expect(!RuleTightening.onlyTightens(rule(.pass), to: edited))
        #expect(!RuleTightening.onlyTightens(rule(.deny), to: rule(.pass)))
    }

    @Test func turningOnTightensAndOffLoosens() {
        #expect(RuleTightening.onlyTightens(rule(.allow, enabled: false), to: rule(.allow)))
        #expect(!RuleTightening.onlyTightens(rule(.deny), to: rule(.deny, enabled: false)))
    }

    @Test func priorityTightensADenyAndLoosensAnAllow() {
        #expect(RuleTightening.onlyTightens(rule(.deny), to: rule(.deny, priority: true)))
        #expect(!RuleTightening.onlyTightens(rule(.deny, priority: true), to: rule(.deny)))
        #expect(!RuleTightening.onlyTightens(rule(.allow), to: rule(.allow, priority: true)))
        #expect(RuleTightening.onlyTightens(rule(.allow, priority: true), to: rule(.allow)))
    }

    @Test func aDenyMayLastLongerButNotShorter() {
        let now = Date()
        let soon = rule(.deny, lifetime: .until(now.addingTimeInterval(60)))
        let later = rule(.deny, lifetime: .until(now.addingTimeInterval(600)))
        #expect(RuleTightening.onlyTightens(soon, to: later))
        #expect(RuleTightening.onlyTightens(soon, to: rule(.deny)))
        #expect(!RuleTightening.onlyTightens(later, to: soon))
        #expect(!RuleTightening.onlyTightens(rule(.deny), to: soon))
        #expect(!RuleTightening.onlyTightens(rule(.deny, lifetime: .untilLogout), to: later), "unclear cases loosen")
    }

    @Test func namesNotesOrderAndReviewChangeNothing() {
        var edited = rule(.allow)
        let current = edited
        edited.name = "Chat"
        edited.notes = "for work"
        edited.sortOrder = 7
        edited.isUnapproved = true
        edited.matchCount = 3
        #expect(RuleTightening.onlyTightens(current, to: edited))
    }

    @Test func conditionsGroupsAndExtrasCountAsLoosening() {
        let current = rule(.deny)
        var wider = current
        wider.condition.port = .any
        var narrower = current
        narrower.condition.server = .host("other.example")
        var moved = current
        moved.groupID = UUID()
        var scheduled = current
        scheduled.scheduleID = UUID()
        var killSwitch = rule(.allow)
        killSwitch.vpn = .required
        for edited in [wider, narrower, moved, scheduled] { #expect(!RuleTightening.onlyTightens(current, to: edited)) }
        #expect(!RuleTightening.onlyTightens(killSwitch, to: rule(.allow)))
        #expect(!RuleTightening.onlyTightens(rule(.allow), to: killSwitch), "when in doubt an edit loosens")
    }

    @Test func groupsMayBeRenamedRecoloredMovedAndTurnedOn() {
        let current = RuleGroup(name: "Work", isEnabled: false)
        var edited = current
        edited.name = "Office"
        edited.color = .red
        edited.sortOrder = 4
        edited.isEnabled = true
        #expect(RuleTightening.onlyTightens(current, to: edited))
        #expect(!RuleTightening.onlyTightens(edited, to: current), "turning it off loosens")
        var scoped = edited
        scoped.machineID = "this-mac"
        #expect(!RuleTightening.onlyTightens(edited, to: scoped))
    }

    @Test func objectGroupsMayOnlyBeRenamed() {
        let hosts = HostGroup(name: "Servers", entries: ["a.example"])
        var renamed = hosts
        renamed.name = "Chat servers"
        var added = hosts
        added.entries.append("b.example")
        #expect(RuleTightening.onlyRenames(hosts, to: renamed))
        #expect(!RuleTightening.onlyRenames(hosts, to: added))
        let ports = PortGroup(name: "Web", entries: ["443"])
        var fewer = ports
        fewer.entries = []
        #expect(!RuleTightening.onlyRenames(ports, to: fewer))
        let apps = AppGroup(name: "Chat")
        var tagged = apps
        tagged.tags = ["work"]
        #expect(!RuleTightening.onlyRenames(apps, to: tagged))
    }

    @Test func anAllowKeepsWhatOnlyItHolds() {
        var routed = rule(.allow, priority: true)
        routed.routeVia = .interface(name: "utun4")
        var unprioritized = routed
        unprioritized.isPriority = false
        var asking = routed
        asking.action = .ask
        #expect(!RuleTightening.onlyTightens(routed, to: unprioritized), "the strongest Allow chooses the route")
        #expect(!RuleTightening.onlyTightens(routed, to: asking))
        var denying = routed
        denying.action = .deny
        #expect(!RuleTightening.onlyTightens(routed, to: denying), "a narrower Allow may still let it through, without the route")
        var helpers = rule(.allow)
        helpers.coversHelpers = true
        var helpersAsk = helpers
        helpersAsk.action = .ask
        #expect(!RuleTightening.onlyTightens(helpers, to: helpersAsk), "Ask covers helpers without a signature")
        var ofOne = rule(.allow)
        ofOne.condition.app = .app(AppRef(name: "Chat", bundleID: "com.example.chat"))
        var ofOneAsk = ofOne, ofOneDeny = ofOne
        (ofOneAsk.action, ofOneDeny.action) = (.ask, .deny)
        #expect(!RuleTightening.onlyTightens(ofOne, to: ofOneAsk) && RuleTightening.mayLoosen(ofOne, to: ofOneAsk), "Ask covers the tools in its bundle")
        #expect(RuleTightening.onlyTightens(ofOne, to: ofOneDeny) && RuleTightening.onlyTightens(ofOneAsk, to: ofOneDeny))
    }

    @Test func whatARuleDoesOnItsScheduleCounts() {
        func scheduled(_ action: RuleAction, _ then: RuleAction?, priority: Bool = false, lifetime: RuleLifetime = .forever) -> Rule {
            var rule = rule(action, priority: priority, lifetime: lifetime)
            (rule.scheduleID, rule.scheduledAction) = (id, then)
            return rule
        }
        for then in [nil, .allow, .deny, .ask, .pass] as [RuleAction?] {
            let denies = then == nil || then == .deny, allows = then == nil || then == .allow
            #expect(RuleTightening.onlyTightens(scheduled(.deny, then), to: scheduled(.deny, then, priority: true)) == denies)
            #expect(RuleTightening.onlyTightens(scheduled(.deny, then, lifetime: .until(created)), to: scheduled(.deny, then)) == denies)
            #expect(RuleTightening.onlyTightens(scheduled(.allow, then, priority: true), to: scheduled(.allow, then)) == allows)
        }
        var filling = rule(.allow), denying: Rule
        filling.extras = RuleExtras(hostGroupID: id)
        denying = filling
        denying.action = .deny
        #expect(!RuleTightening.onlyTightens(filling, to: denying), "it would fill the group at other times")
        var exempt = rule(.allow)
        exempt.vpn = .exempt
        denying = exempt
        denying.action = .deny
        #expect(!RuleTightening.onlyTightens(exempt, to: denying), "it keeps connections out of a tunnel")
    }

    @Test func profilesTightenOnlyInClearSteps() {
        let current = Profile(name: "Home", mode: .silentAllow, incomingDefault: .allow)
        var stricter = current
        stricter.name = "House"
        stricter.mode = .alert
        stricter.incomingDefault = .deny
        stricter.trustsLocalNetwork = false
        stricter.enabledGroupIDs.insert(UUID())
        #expect(RuleTightening.onlyTightens(current, to: stricter))
        #expect(!RuleTightening.onlyTightens(stricter, to: current))
        var scheduled = current
        scheduled.scheduleID = UUID()
        var trusting = current
        trusting.trustsLocalNetwork = true
        var fallback = current
        fallback.isFallback = true
        for edited in [scheduled, trusting, fallback] { #expect(!RuleTightening.onlyTightens(current, to: edited)) }
    }

    @Test func theLibrarySeesEveryProperty() throws {
        func unseen<Item: Encodable>(_ item: Item) throws -> [String] {
            let saved = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(item)) as? [String: Any])
            return Mirror(reflecting: item).children.compactMap(\.label).filter { saved[$0] == nil }
        }
        var full = Rule(action: .deny, condition: RuleCondition(), modifiedAt: created, lastMatchedAt: created, groupID: group, exceptionForBlocklistID: id,
                        extras: RuleExtras(), scheduleID: id, sectionScheduleID: id, scheduledAction: .deny, machineID: "M")
        (full.isAutomaticBlock, full.blocksUnlessAllowed, full.coversHelpers, full.vpn) = (true, true, true, .required)
        (full.exitCountry, full.routeVia, full.routeIfUnavailable) = (ExitCountryRule(countries: ["PL"]), .interface(name: "utun1"), .block)
        (full.routeFallback, full.serviceClass) = (RouteFallback(interface: "en1"), .background)
        full.hasUnknownCondition = true
        #expect(try unseen(full) == ["isManaged"])
        var work = RuleGroup(name: "Work", machineID: "M")
        work.keepsAtBottom = true
        #expect(try unseen(work).isEmpty)
        var managed = rule(.deny)
        managed.isManaged = true
        #expect(!RuleTightening.onlyTightens(rule(.deny), to: managed) && RuleTightening.mayLoosen(rule(.deny), to: managed) && !RuleTightening.onlyBlocks(managed))
        #expect(RuleTightening.mayLoosen(managed, to: managed), "no program edits one")
    }
}
