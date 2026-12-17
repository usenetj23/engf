import Foundation
import Testing
@testable import ENGFCore

@Suite("Traffic compared with before") struct TrafficContextTests {
    private static let calendar = { var c = Calendar(identifier: .gregorian); c.timeZone = TimeZone(identifier: "Europe/Warsaw")!; return c }()
    private static let now = calendar.date(from: DateComponents(year: 2026, month: 12, day: 17, hour: 19, minute: 40, second: 5))!
    private static let app = AppIdentity(name: "One", bundleID: "com.example.one", path: "/Applications/One.app", signing: .apple)
    private static let other = AppIdentity(name: "Two", bundleID: "com.example.two", path: "/Applications/Two.app", signing: .apple)

    private func context(_ ledger: TrafficLedger, _ range: TrafficRange, appID: String? = nil) -> TrafficContext {
        ledger.context(range, samples: ledger.series(range, appID: appID, now: Self.now, calendar: Self.calendar), appID: appID, now: Self.now, calendar: Self.calendar)
    }

    @Test(arguments: TrafficRange.allCases) func thePeriodBeforeEndsAtTheSameMoment(_ range: TrafficRange) throws {
        var ledger = TrafficLedger()
        let start = try #require(ledger.series(range, now: Self.now, calendar: Self.calendar).first?.bucketStart)
        let component: (Calendar.Component, Int) = switch range {
        case .m5: (.minute, -5); case .m15: (.minute, -15); case .h1: (.hour, -1); case .h24: (.hour, -24)
        case .d7: (.day, -7); case .d30: (.day, -30); case .m12: (.month, -12)
        }
        func earlier(_ date: Date) -> Date { Self.calendar.date(byAdding: component.0, value: component.1, to: date)! }
        func add(_ app: AppIdentity, _ bytes: UInt64, _ date: Date) { ledger.record(app: app, at: date, bytesIn: bytes, bytesOut: 0, connections: 1, denied: 0, calendar: Self.calendar) }
        add(Self.app, 1, earlier(start).addingTimeInterval(-2 * 86_400))
        add(Self.app, 10, earlier(start))
        add(Self.other, 100, start.addingTimeInterval(-1))
        add(Self.app, 1_000, start)
        let previous = try #require(context(ledger, range).previous)
        let isWhole = range == .m5 || range == .h1
        #expect(previous.totals.bytesIn == (isWhole ? 110 : 10))
        #expect(previous.samples.map(\.bytesIn).reduce(0, +) == 110)
        #expect(previous.samples.count == ledger.series(range, now: Self.now, calendar: Self.calendar).count)
        #expect(context(ledger, range, appID: Self.app.id).previous?.totals.bytesIn == 10)
    }

    @Test func aNewInstallationHasNothingToCompareWith() {
        var ledger = TrafficLedger()
        #expect(context(ledger, .h24) == .empty)
        ledger.record(app: Self.app, at: Self.now.addingTimeInterval(-3 * 3_600), bytesIn: 5, bytesOut: 5, connections: 1, denied: 0, calendar: Self.calendar)
        #expect(context(ledger, .h24).previous == nil && context(ledger, .d7).previous == nil)
    }

    @Test func aSpikeNamesWhoMovedTheData() throws {
        var ledger = TrafficLedger()
        for hour in 0..<24 {
            let at = Self.now.addingTimeInterval(Double(-hour) * 3_600)
            ledger.record(app: Self.app, at: at, bytesIn: 100, bytesOut: 0, connections: 1, denied: 0, calendar: Self.calendar)
            if hour == 5 { ledger.record(app: Self.other, at: at, bytesIn: 900, bytesOut: 0, connections: 1, denied: 0, calendar: Self.calendar) }
        }
        let spike = try #require(context(ledger, .h24).spikes.first)
        #expect(context(ledger, .h24).spikes.count == 1)
        #expect(spike.bytes == 1_000 && spike.times == 10 && spike.apps.map(\.app.name) == ["Two", "One"])
        #expect(spike.end.timeIntervalSince(spike.start) == 3_600)
        #expect(context(ledger, .h24, appID: Self.app.id).spikes.isEmpty)
    }

    @Test func theFlowDiagramKeepsEveryByte() {
        let flows = (0..<200).map { SankeyLayout.Flow(bytes: UInt64($0 * 7), first: $0 % 12, second: $0 % 9, third: $0) }
        let layout = SankeyLayout(flows, limits: (5, 4, 6), height: 300, gap: 10, least: 4)
        let total = flows.reduce(UInt64(0)) { $0 + $1.bytes }
        for (column, limit) in [5, 4, 6].enumerated() {
            let nodes = layout.nodes.filter { $0.column == column }
            #expect(nodes.count == limit + 1 && nodes.last?.key == nil)
            #expect(nodes.reduce(UInt64(0)) { $0 + $1.bytes } == total)
        }
        #expect(Set(layout.nodes.map(\.id)).count == layout.nodes.count)
        #expect(SankeyLayout([], limits: (5, 4, 6), height: 300, gap: 10, least: 4).nodes.isEmpty)
    }

    @Test func connectionsAreSummedFromAMomentOn() {
        let traffic = FlowTraffic()
        for (id, ago, bytes) in [("a", 3.0, 5), ("a", 1.0, 7), ("b", 1.0, 2)] as [(String, Double, UInt64)] {
            traffic.record([(id, bytes, bytes * 2)], at: Self.now.addingTimeInterval(-ago * 3_600), calendar: Self.calendar)
        }
        let sums = traffic.sums(.hour, from: Self.now.addingTimeInterval(-2 * 3_600), flows: ["b", "a", "c"].map(FlowTraffic.key))
        #expect(sums.map(\.received) == [2, 7, 0] && sums.map(\.sent) == [4, 14, 0])
    }
}
