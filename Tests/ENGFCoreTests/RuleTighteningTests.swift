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

    @Test func anAllowThatRoutesOrCoversHelpersKeepsPriorityAndAction() {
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
        #expect(RuleTightening.onlyTightens(routed, to: denying))
        var helpers = rule(.allow)
        helpers.coversHelpers = true
        var helpersAsk = helpers
        helpersAsk.action = .ask
        #expect(!RuleTightening.onlyTightens(helpers, to: helpersAsk), "Ask covers helpers without a signature")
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
}
