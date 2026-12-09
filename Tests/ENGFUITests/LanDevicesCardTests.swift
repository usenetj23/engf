import Testing
@testable import ENGFUI

@MainActor
@Suite("LAN devices card") struct LanDevicesCardTests {
    @Test func collapsedListShowsTwelveAndTheRestWhenExpanded() {
        #expect(LanDevicesCard.visibleCount(total: 16, showsAll: false) == 12)
        #expect(LanDevicesCard.visibleCount(total: 16, showsAll: true) == 16)
        #expect(LanDevicesCard.visibleCount(total: 5, showsAll: false) == 5)
        #expect(LanDevicesCard.visibleCount(total: 0, showsAll: true) == 0)
    }
}
