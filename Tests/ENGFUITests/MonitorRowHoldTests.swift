import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Held row order") struct MonitorRowHoldTests {
    private func row(_ id: String, servers: [MonitorRow] = []) -> MonitorRow {
        MonitorRow(.init(id: id, kind: servers.isEmpty ? .server : .group, grouping: .apps, title: id, subtitle: nil, app: nil,
                         countryCode: nil, verdict: .allowed, location: "", port: 0, portText: "", sent: 0, received: 0,
                         lastSeen: .distantPast, isLive: false, isIncoming: false, childCount: servers.count, servers: servers))
    }

    private let listing = HeldRowOrder.Listing(grouping: .apps, range: .h1, span: nil, filters: MonitorFilter(), term: "",
                                               sortOrder: MonitorViewModel.defaultSortOrder, scope: ViewScope())

    @Test func knownRowsKeepTheirPlacesAndNewOnesFollow() {
        var held = HeldRowOrder()
        held.remember([row("a"), row("b"), row("c")], for: listing)
        let next = held.holding([row("d"), row("c"), row("a"), row("b")])
        #expect(next.map(\.id) == ["a", "b", "c", "d"])
    }

    @Test func serversInsideAGroupAreHeldToo() {
        var held = HeldRowOrder()
        held.remember([row("g", servers: [row("1"), row("2")])], for: listing)
        let next = held.holding([row("g", servers: [row("3"), row("2"), row("1")])])
        #expect(next.first?.servers.map(\.id) == ["1", "2", "3"])
    }

    @Test func rowsThatLeftAreNotBroughtBack() {
        var held = HeldRowOrder()
        held.remember([row("a"), row("b")], for: listing)
        #expect(held.holding([row("b")]).map(\.id) == ["b"])
    }

    @Test func remembersTheListingItWasMadeFor() {
        var held = HeldRowOrder()
        #expect(held.listing == nil)
        held.remember([], for: listing)
        #expect(held.listing == listing)
        var other = listing
        other.term = "example"
        #expect(held.listing != other)
    }

    @Test func groupNounsNameTheFirstColumnAndTheInspector() {
        #expect(MonitorRow.groupNoun(.apps) == "Application")
        #expect(MonitorRow.groupNoun(.countries) == "Country")
        #expect(MonitorRow.groupNoun(.flat) == "Connection")
        let vm = MonitorViewModel()
        #expect(vm.firstColumnTitle == "Application / Server")
    }
}
