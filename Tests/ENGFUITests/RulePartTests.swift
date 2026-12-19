import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Parts of the rule editor") struct RulePartTests {
    private static func draft(_ action: RuleAction, route: RouteTarget? = nil) -> RuleDraft {
        var rule = Rule(action: action, condition: RuleCondition(), groupID: UUID())
        rule.routeVia = route
        return RuleDraft(rule: rule)
    }

    private static let routingOff = FeatureAvailability(routing: false)
    private static let routingOn = FeatureAvailability(routing: true)

    @Test func routingShowsForAnAllowRuleWhileRoutingIsOn() {
        #expect(RulePart.shown(for: Self.draft(.allow), features: Self.routingOn).contains(.routing))
    }

    @Test func routingIsAbsentWhenRoutingIsOffAndTheRuleHasNoRoute() {
        #expect(!RulePart.shown(for: Self.draft(.allow), features: Self.routingOff).contains(.routing))
    }

    @Test func aRuleThatCarriesARouteAlwaysShowsIt() {
        let routed = Self.draft(.allow, route: .interface(name: "en0"))
        #expect(RulePart.shown(for: routed, features: Self.routingOff).contains(.routing))
    }

    @Test func aPartOnceShownStaysWhileTheEditorIsOpen() {
        #expect(RulePart.shown(for: Self.draft(.allow), features: Self.routingOff, keepsRouting: true).contains(.routing))
        #expect(!RulePart.shown(for: Self.draft(.deny), features: Self.routingOff, keepsRouting: true).contains(.routing))
    }

    @Test func aDenyRuleHasNoRoutingPart() {
        #expect(!RulePart.shown(for: Self.draft(.deny), features: Self.routingOn).contains(.routing))
    }

    @Test func locationAlwaysShows() {
        let hidden = FeatureAvailability(locations: false, routing: false)
        #expect(RulePart.shown(for: Self.draft(.deny), features: hidden).contains(.location))
        #expect(RulePart.shown(for: Self.draft(.allow), features: hidden).contains(.location))
    }
}
