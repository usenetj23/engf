import Testing
@testable import ENGFUI

@MainActor
@Suite("Local ranges field") struct LocalRangesFieldTests {
    @Test func keepsValidEntriesInOrderWithoutDuplicates() {
        #expect(LocalRangesField.parse("100.64.0.0/10, 203.0.113.7 100.64.0.0/10; nonsense") == ["100.64.0.0/10", "203.0.113.7"])
    }

    @Test func masksTheHostBitsOfARange() {
        #expect(LocalRangesField.parse("100.64.3.4/10") == ["100.64.0.0/10"])
    }

    @Test func dropsRangesThatWouldMakeTheInternetLocal() {
        #expect(LocalRangesField.parse("0.0.0.0/0 ::/0 10.0.0.0/7 2000::/15 10.0.0.0/8 fd00::/16").count == 2)
    }

    @Test func emptyTextIsNoRanges() {
        #expect(LocalRangesField.parse("  ").isEmpty)
    }
}
