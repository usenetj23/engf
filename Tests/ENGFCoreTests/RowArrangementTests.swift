import Testing
@testable import ENGFCore

@Suite("Row arrangement") struct RowArrangementTests {
    private func row(_ key: UInt64, group: UInt32, value: Double, country: String? = nil, sent: UInt64 = 0) -> RowArrangement.Row {
        let place = country.map(RowArrangement.number) ?? RowArrangement.none
        let flags: RowArrangement.Flags = country == nil ? .connection : [.connection, .countryFlag]
        return RowArrangement.Row(key: key, value: value, last: value, sent: sent, received: 1, up: 0, down: 0, group: group, country: place, place: place, flags: flags.rawValue)
    }

    @Test func groupsComeBackWithTheirRowsInOrderAndTheirSums() {
        let rows = [row(1, group: 1, value: 3, country: "US", sent: 5), row(2, group: 0, value: 9), row(3, group: 1, value: 1, country: "DE", sent: 6)]
        let (order, groups) = RowArrangement.arrange(rows, groupCount: 2)
        #expect(order == [2, 0, 1])
        #expect(groups.map(\.number) == [1, 0] && groups.map(\.start) == [0, 2] && groups.map(\.count) == [2, 1])
        #expect(groups[0].sent == 11 && groups[0].received == 2 && groups[0].last == 3 && groups[0].countries == 2)
        #expect([groups[0].flags.0, groups[0].flags.1, groups[0].flags.2].compactMap(RowArrangement.country) == ["DE", "US"])
        #expect(groups[1].first_located == RowArrangement.none)
    }

    @Test func nothingAndGroupsOutOfRangeAreLeftOut() {
        #expect(RowArrangement.arrange([], groupCount: 0).order.isEmpty)
        let (order, groups) = RowArrangement.arrange([row(1, group: 5, value: 0), row(2, group: 0, value: 0)], groupCount: 1)
        #expect(order == [1] && groups.count == 1)
    }

    @Test func countryNumbersSortAsTheirCodes() {
        let codes = ["??", "AD", "DE", "LAN", "US"]
        #expect(codes.map(RowArrangement.number).sorted().map(RowArrangement.country) == codes)
        #expect(RowArrangement.country(RowArrangement.none) == nil)
    }
}
