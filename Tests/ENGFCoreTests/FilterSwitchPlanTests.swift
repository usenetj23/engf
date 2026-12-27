import Testing
@testable import ENGFCore

@Suite("What to do with the Mac wide filter switch") struct FilterSwitchPlanTests {
    @Test func wantingItOnAlwaysSwitchesOn() {
        #expect(FilterSwitchPlan.plan(wantsEnabled: true, holdsFilter: false, heldElsewhere: false) == .switchOn)
        #expect(FilterSwitchPlan.plan(wantsEnabled: true, holdsFilter: true, heldElsewhere: false) == .switchOn)
        #expect(FilterSwitchPlan.plan(wantsEnabled: true, holdsFilter: false, heldElsewhere: true) == .switchOn)
    }

    @Test func aConfirmedHolderTurnsItOffAtOnce() {
        #expect(FilterSwitchPlan.plan(wantsEnabled: false, holdsFilter: true, heldElsewhere: false) == .switchOff)
        #expect(FilterSwitchPlan.plan(wantsEnabled: false, holdsFilter: true, heldElsewhere: true) == .switchOff)
    }

    @Test func anotherSessionHoldingItLeavesTheSwitchAlone() {
        #expect(FilterSwitchPlan.plan(wantsEnabled: false, holdsFilter: false, heldElsewhere: true) == .waitForHolder)
    }

    @Test func aColdWishToTurnItOffConfirmsHoldershipFirst() {
        #expect(FilterSwitchPlan.plan(wantsEnabled: false, holdsFilter: false, heldElsewhere: false) == .confirmHolder)
    }
}
