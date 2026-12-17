import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Network Monitor chart", .serialized) @MainActor struct MonitorChartTests {
    private static let now = Date()

    private static func connection(_ app: String, _ host: String, ip: String, country: String, incoming: Bool = false) -> Connection {
        let identity = AppIdentity(name: app, bundleID: app, path: "/Applications/\(app).app", signing: .adHoc)
        let geo = GeoLocation(country: country, countryCode: country, latitude: 1, longitude: 1)
        return Connection(app: identity, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp, geo: geo),
                          direction: incoming ? .incoming : .outgoing, firstSeen: now, lastSeen: now, verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "Test"))
    }

    private static func model() throws -> AppModel { AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator()) }

    private static func feed(_ model: AppModel, _ flows: [(Connection, UInt64, UInt64)]) {
        for (c, received, sent) in flows {
            model.handle(.opened(c))
            model.handle(.traffic(id: c.id, bytesSent: sent, bytesReceived: received, at: Date()))
            model.handle(TrafficSampleEvent(app: c.app, at: Date(), bytesIn: received, bytesOut: sent))
        }
        model.secondTick(1)
    }

    private static func chart(_ model: AppModel, _ grouping: ConnectionGrouping, change: (AppModel) -> Void = { _ in }) -> MonitorChart {
        model.monitorGrouping = grouping
        change(model)
        let vm = MonitorViewModel()
        vm.searchDelay = .zero
        vm.start(model: model)
        defer { vm.stop() }
        return vm.chart
    }

    private static func totals(_ chart: MonitorChart) -> [String: UInt64] {
        Dictionary(uniqueKeysWithValues: chart.series.map { ($0.title, $0.bytes(.total).reduce(0, +)) })
    }

    private static func threeFlows() -> [(Connection, UInt64, UInt64)] {
        [(connection("Alpha", "a.example.com", ip: "93.184.216.34", country: "US"), 1_000, 100),
         (connection("Beta", "b.example.com", ip: "93.184.216.35", country: "DE"), 500, 50),
         (connection("Beta", "printer.local", ip: "192.168.1.9", country: "DE", incoming: true), 30, 3)]
    }

    @Test func theChartIsSplitLikeTheTable() throws {
        let model = try Self.model()
        Self.feed(model, Self.threeFlows())
        #expect(Self.totals(Self.chart(model, .network)) == ["Internet": 1_650, "Local Network": 33])
        #expect(Self.totals(Self.chart(model, .direction)) == ["Outgoing": 1_650, "Incoming": 33])
        #expect(Self.totals(Self.chart(model, .countries)) == ["US": 1_100, "DE": 583])
        #expect(Self.totals(Self.chart(model, .apps)) == ["Alpha": 1_100, "Beta": 583])
        let flat = Self.chart(model, .flat)
        #expect(Self.totals(flat) == ["Received": 1_530, "Sent": 153])
        #expect(!flat.isSplit)
    }

    @Test func filtersAndSearchNarrowTheChartToo() throws {
        let model = try Self.model()
        Self.feed(model, Self.threeFlows())
        #expect(Self.totals(Self.chart(model, .countries) { $0.monitorFilter.direction = .incoming }) == ["DE": 33])
        model.monitorFilter = MonitorFilter()
        #expect(Self.totals(Self.chart(model, .countries) { $0.searchText = "b.example" }) == ["DE": 550])
    }

    @Test func olderHistoryIsShownAsItWasRecorded() throws {
        let model = try Self.model()
        let flows = Self.threeFlows()
        for (c, received, sent) in flows {
            model.handle(.opened(c))
            model.handle(TrafficSampleEvent(app: c.app, at: Date(), bytesIn: received, bytesOut: sent))
        }
        model.secondTick(1)
        #expect(model.flowTrafficSince == nil)
        #expect(Self.totals(Self.chart(model, .countries)) == ["Not broken down": 1_683])
        #expect(Self.totals(Self.chart(model, .apps)) == ["Alpha": 1_100, "Beta": 583])
        #expect(Self.totals(Self.chart(model, .flat)) == ["Received": 1_530, "Sent": 153])
        #expect(Self.chart(model, .countries) { $0.monitorFilter.direction = .incoming }.isEmpty)
    }

    @Test func manyGroupsFoldIntoOtherAndKeepTheirColour() throws {
        let model = try Self.model()
        Self.feed(model, (0..<9).map { i in (Self.connection("App\(i)", "h\(i).example.com", ip: "93.184.216.\(i + 1)", country: "US"), UInt64(900 - i * 100), 0) })
        model.monitorGrouping = .domains
        model.monitorGrouping = .apps
        let vm = MonitorViewModel()
        vm.start(model: model)
        defer { vm.stop() }
        #expect(vm.chart.series.map(\.title) == ["App0", "App1", "App2", "App3", "App4", "App5", "Other"])
        let before = Dictionary(uniqueKeysWithValues: vm.chart.series.map { ($0.id, $0.ink) })
        Self.feed(model, [(Self.connection("App5", "h5.example.com", ip: "93.184.216.6", country: "US"), 5_000, 0)])
        model.monitorRange = .h24
        vm.refresh()
        for series in vm.chart.series { #expect(before[series.id] == series.ink) }
        #expect(Set(vm.chart.series.map(\.ink)).count == vm.chart.series.count)
    }

    @Test func rebuildsAreHeldBack() throws {
        let model = try Self.model()
        Self.feed(model, Self.threeFlows())
        var builder = MonitorChartBuilder()
        var request = MonitorChartBuilder.Request(grouping: .flat, range: .h24, isNarrowed: false, filters: MonitorFilter(), term: "", scope: ViewScope())
        let start = Date()
        for second in 0..<60 { _ = builder.next(request, rows: [], model: model, now: start.addingTimeInterval(Double(second))) }
        #expect(builder.builds == 2)
        request.grouping = .countries
        #expect(builder.next(request, rows: [], model: model, now: start.addingTimeInterval(60)) != nil)
    }

    @Test func clearingAndRemovingForgetTheBytes() throws {
        let model = try Self.model()
        let flows = Self.threeFlows()
        Self.feed(model, flows)
        model.removeFromHistory([try #require(model.connections.first { $0.id == flows[0].0.id })])
        let left = Self.totals(Self.chart(model, .countries))
        #expect(left["DE"] == 583 && left["US"] == nil)
        model.clearHistory()
        #expect(model.flowTraffic.rowCount == 0 && model.flowTrafficSince == nil)
        #expect(Self.chart(model, .countries).isEmpty)
    }

    @Test(arguments: [TimeZone(identifier: "Europe/Warsaw")!, TimeZone(identifier: "America/St_Johns")!])
    func columnsCoverTheirPeriod(zone: TimeZone) throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        let now = try #require(calendar.date(from: DateComponents(year: 2026, month: 3, day: 30, hour: 14, minute: 37, second: 12)))
        for range in TrafficRange.allCases {
            let columns = MonitorChartColumns.make(range: range, span: nil, now: now, calendar: calendar)
            #expect(columns.seconds.count == columns.edges.count - 1 && columns.seconds.count <= MonitorChartColumns.most)
            #expect(zip(columns.edges, columns.edges.dropFirst()).allSatisfy { $0 < $1 })
            #expect(columns.edges[columns.edges.count - 2] <= now && now < columns.edges.last!)
            #expect(columns.seconds.allSatisfy { $0 > 0 })
        }
        #expect(MonitorChartColumns.make(range: .d30, span: nil, now: now, calendar: calendar).edges.allSatisfy { calendar.startOfDay(for: $0) == $0 })
        let day = 86_400.0
        let spans: [(TimeInterval, TimeInterval, TrafficResolution)] = [(1_800, 600, .tenSeconds), (3_500, 3_400, .tenSeconds), (18_000, 17_000, .minute),
                                                                        (600_000, 500_000, .hour), (40 * day, 30 * day, .day), (900 * day, 899 * day, .day)]
        for (age, length, res) in spans {
            let span = DateInterval(start: now.addingTimeInterval(-age), duration: length)
            let columns = MonitorChartColumns.make(range: .h1, span: span, now: now, calendar: calendar)
            #expect(columns.resolution == res)
            #expect(columns.seconds.count <= MonitorChartColumns.most)
            #expect(columns.edges.first! <= span.start && columns.edges.last! >= span.end)
        }
    }

    @Test func aColumnThatJustBeganIsNotDrawn() {
        let hour = Date(timeIntervalSince1970: 1_800_000_000)
        for (elapsed, drawn) in [(5.0, false), (25.0, true)] {
            let chart = MonitorChart(columns: .make(range: .h1, span: nil, now: hour.addingTimeInterval(elapsed)))
            #expect(chart.isDrawn(59) == drawn)
            #expect(chart.isDrawn(58))
        }
    }

    @Test func everySeriesStandsOnTheAxisWithTheLargestBehind() {
        let columns = MonitorChartColumns.make(range: .h1, span: nil, now: Date(timeIntervalSince1970: 1_800_000_000 + 59))
        let none = [UInt64](repeating: 0, count: 60)
        let series = [("a", 60), ("b", 120), ("c", 600)].map { id, bytes in
            MonitorChart.Series(id: id, title: id, ink: .rest, received: [UInt64](repeating: UInt64(bytes), count: 60), sent: none)
        }
        let near = { (a: Double, b: Double) in abs(a - b) < 0.02 }
        for grouping in [ConnectionGrouping.apps, .flat] {
            let chart = MonitorChart(grouping: grouping, columns: columns, series: series)
            let scale = MonitorChartScale(chart, data: .total, hidden: ["c"], softensPeaks: false, isRound: false)
            let layers = MonitorChartLayer.layers(chart, data: .total, hidden: ["c"], scale: scale)
            #expect(layers.map(\.id) == ["b", "a"])
            #expect(near(layers[0].points[5].y, 1) && near(layers[1].points[5].y, 0.5))
            #expect(zip(layers[0].points, layers[0].points.dropFirst()).allSatisfy { $0.x < $1.x })
        }
        let empty = MonitorChartScale(MonitorChart(), data: .total, hidden: [], softensPeaks: true)
        #expect(MonitorChartLayer.layers(MonitorChart(), data: .total, hidden: [], scale: empty).isEmpty)
    }

    @Test func theScaleOfTheLargeChartEndsAtARoundSpeed() {
        let columns = MonitorChartColumns.make(range: .h1, span: nil, now: Date(timeIntervalSince1970: 1_800_000_000 + 59))
        let bytes = [UInt64](repeating: 60 * 330, count: 60), none = [UInt64](repeating: 0, count: 60)
        let chart = MonitorChart(columns: columns, series: [.init(id: "a", title: "a", ink: .rest, received: bytes, sent: none)])
        let soft = MonitorChartScale(chart, data: .total, hidden: [], softensPeaks: true)
        #expect(soft.top == 400)
        #expect(soft.labels.map(\.share) == [0, 0.5, 0.5.squareRoot(), 0.75.squareRoot(), 1])
        #expect((5...6).contains(chart.times.count))
    }

    @Test func theCurveNeverGoesBeyondItsPoints() {
        let points = [0.2, 1, 0, 0, 0.9, 0.3].enumerated().map { MonitorChartLayer.Point(x: Double($0.offset) / 5, y: $0.element) }
        let box = MonitorChartCurve(points: points, isFilled: false).path(in: CGRect(x: 0, y: 0, width: 500, height: 64)).boundingRect
        #expect(box.minY >= 1 && box.maxY <= 63 && box.width == 500)
        let quiet = [0, 0, 1, 0, 0].enumerated().map { MonitorChartLayer.Point(x: Double($0.offset) / 4, y: $0.element) }
        let edge = MonitorChartCurve(points: quiet, isFilled: false).path(in: CGRect(x: 0, y: 0, width: 400, height: 64))
        #expect(!edge.strokedPath(StrokeStyle(lineWidth: 2)).contains(CGPoint(x: 50, y: 63)))
    }

    @Test func pictures() async throws {
        guard let path = ProcessInfo.processInfo.environment["ENGF_CHART_DIR"] else { return }
        let folder = URL(fileURLWithPath: path)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let model = try Self.model()
        await model.load()
        let countries = ["US", "DE", "PL", "NL", "IE", "FR", "SE", "GB"]
        let connections: [Connection] = countries.enumerated().map { i, code in
            let ip = i == 2 ? "192.168.1.9" : "93.184.216.\(i + 1)"
            return Self.connection("App\(i)", "h\(i).example.com", ip: ip, country: code, incoming: i == 3)
        }
        for c in connections { model.handle(.opened(c)) }
        model.flowTrafficSince = Date().addingTimeInterval(-40 * 60)
        for minute in 0..<60 {
            let at = Date().addingTimeInterval(Double(minute - 59) * 60)
            for (i, c) in connections.enumerated() {
                let wave: Double = 1 + sin(Double(minute) / Double(4 + i) + Double(i))
                let received = UInt64(wave * 4_000_000 / Double(i + 1))
                let sent = received / 6
                model.ledger.record(app: c.app, at: at, bytesIn: received, bytesOut: sent)
                if minute >= 20 { model.flowTraffic.record([(c.id, received, sent)], at: at) }
            }
        }
        model.secondTick(1)
        for (name, grouping) in [("countries", ConnectionGrouping.countries), ("network", .network), ("flat", .flat)] {
            model.monitorGrouping = grouping
            let vm = MonitorViewModel()
            vm.start(model: model)
            for dark in [false, true] {
                let strip = VStack(spacing: 0) {
                    MonitorChartPlot(chart: vm.chart, onSelect: { _, _ in }, startColumn: 35).frame(height: 64).zIndex(1)
                    MonitorChartKey(chart: vm.chart)
                    Color.clear.frame(height: 160)
                }
                .padding().frame(width: 800)
                try Self.draw(strip, model: model, size: NSSize(width: 800, height: 270), dark: dark, to: folder.appendingPathComponent("strip-\(name)-\(dark ? "dark" : "light").png"))
                try Self.draw(MonitorChartSheet(vm: vm, onSelect: { _, _ in }), model: model, size: NSSize(width: 1_000, height: 720), dark: dark, to: folder.appendingPathComponent("sheet-\(name)-\(dark ? "dark" : "light").png"))
            }
            vm.stop()
        }
    }

    @Test func recorded() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let path = env["ENGF_CHART_DIR"], let db = env["ENGF_SNAPSHOT_DB"] else { return }
        let folder = URL(fileURLWithPath: path)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let model = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await model.load()
        for (name, grouping, range) in [("apps-h1", ConnectionGrouping.apps, TrafficRange.h1), ("flat-h1", .flat, .h1), ("apps-h24", .apps, .h24), ("network-m15", .network, .m15), ("apps-d7", .apps, .d7)] {
            model.monitorGrouping = grouping
            model.monitorRange = range
            let vm = MonitorViewModel()
            vm.start(model: model)
            let strip = VStack(spacing: 0) {
                MonitorChartPlot(chart: vm.chart, onSelect: { _, _ in }).frame(height: 64)
                MonitorChartKey(chart: vm.chart)
                MonitorChartPlot(chart: vm.chart, showsAxes: true, onSelect: { _, _ in }).frame(height: 300)
            }
            try Self.draw(strip.padding(), model: model, size: NSSize(width: 1_000, height: 420), dark: false, to: folder.appendingPathComponent("real-\(name).png"))
            vm.stop()
        }
    }

    private static func draw(_ view: some View, model: AppModel, size: NSSize, dark: Bool, to url: URL) throws {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(origin: NSPoint(x: -4_000, y: 0), size: size), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        window.contentView = NSHostingView(rootView: view.environment(model).frame(width: size.width, height: size.height).background(Theme.canvas))
        window.orderBack(nil)
        defer { window.orderOut(nil) }
        let end = Date().addingTimeInterval(1)
        while Date() < end { autoreleasepool { _ = RunLoop.current.run(mode: .default, before: Date().addingTimeInterval(0.01)) } }
        let content = window.contentView!
        let image = try #require(content.bitmapImageRepForCachingDisplay(in: content.bounds))
        content.cacheDisplay(in: content.bounds, to: image)
        try #require(image.representation(using: .png, properties: [:])).write(to: url)
    }
}
