import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Map replay") struct MapReplayTests {
    private let now = Date()
    private var columns: MonitorChartColumns { .make(range: .h24, span: nil, now: now) }

    @Test func playingStopsAtTheEndAndBeginsAgain() throws {
        var replay = try #require(MapReplay(columns, at: 22, isPlaying: true))
        replay.advance()
        #expect(replay.column == 23 && !replay.isPlaying)
        replay.togglePlaying()
        #expect(replay.column == 0 && replay.isPlaying)
        replay.move(to: 99)
        #expect(replay.column == 23)
        #expect(MapReplay(MonitorChartColumns()) == nil, "Nothing to play")
    }

    @Test func aPartShowsOnlyWhatMovedThen() throws {
        let model = T.model()
        var early = T.flow(T.browser, host: "early.example", ip: "203.0.113.8", cc: "DE", country: "Germany", sent: 900)
        var late = T.flow(T.slack, host: "late.example", ip: "203.0.113.9", cc: "FR", country: "France", sent: 900)
        early.firstSeen = now.addingTimeInterval(-20 * 3_600); late.firstSeen = early.firstSeen
        early.bytesReceived = 900; late.bytesReceived = 900; early.connectionCount = 3
        model.handle(.opened(early)); model.handle(.opened(late))
        model.refreshConnections()
        model.flowTraffic.record([(early.id, 40, 2)], opened: [early.id: 3], at: columns.edges[5])
        model.flowTraffic.record([(late.id, 70, 1)], at: columns.edges[9])
        let cache = MapDataCache(), filter = MapFilter()

        let timeline = cache.timeline(model, filter: filter, now: now)
        #expect(timeline.series.received[5] == 40 && timeline.series.sent[5] == 2 && timeline.series.received[9] == 70)

        let part = try #require(MapReplay(columns, at: 5)).part
        let places = cache.places(model, filter: filter, part: part)
        #expect(places.aggregate.countries.map(\.countryCode) == ["DE"] && places.aggregate.countries[0].bytes == 42)
        #expect(places.aggregate.active.count == 1)
        let rows = cache.rows(model, filter: filter, part: part, selection: MapSelection(countryCode: "DE"))
        #expect(rows.map(\.bytesReceived) == [40] && rows[0].connectionCount == 3)
        #expect(cache.rows(model, filter: filter, part: part, selection: MapSelection(countryCode: "FR")).isEmpty)
        let quiet = try #require(MapReplay(columns, at: 7)).part
        #expect(cache.places(model, filter: filter, part: quiet).aggregate.countries.isEmpty)
        model.flowTraffic.record([(early.id, 5_000, 5_000)], opened: [early.id: 9], at: columns.edges[7])
        let shared = cache.rows(model, filter: filter, part: quiet, selection: MapSelection(countryCode: "DE"))
        #expect(shared.map(\.bytesReceived) == [900] && shared[0].bytesSent == 900 && shared[0].connectionCount == 3, "never more than it has")
        #expect(cache.places(model, filter: filter).aggregate.countries.map(\.countryCode) == ["DE", "US", "FR", "IE"], "Back to the whole period")
    }
}
