import Testing
@testable import ENGFCore

@Suite("Data path plan") struct DataPathPlanTests {
    @Test func onlyLookupFlowsAreReadForTheirWholeLife() {
        #expect(DataPathPlan.rest(lookup: true, awaitsProxy: false, overdue: false) == .passAndReadAll)
        #expect(DataPathPlan.rest(lookup: true, awaitsProxy: true, overdue: false) == .passAndReadAll)
        #expect(DataPathPlan.rest(lookup: false, awaitsProxy: true, overdue: false) == .passAndWatch)
        #expect(DataPathPlan.rest(lookup: false, awaitsProxy: false, overdue: false) == .allow)
    }

    @Test func anAdmittedFlowWhoseGraceRanOutIsDroppedNotLetOut() {
        #expect(DataPathPlan.rest(lookup: false, awaitsProxy: false, overdue: true) == .drop)
    }
}
