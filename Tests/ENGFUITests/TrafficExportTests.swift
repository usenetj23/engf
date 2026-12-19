import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Traffic export and chart labels") struct TrafficExportTests {
    private static let start = Date(timeIntervalSince1970: 1_800_000_000)
    private static let app = AppIdentity(name: "Mail, Inc", bundleID: "com.example.mail", path: "/Applications/Mail.app", signing: .apple)

    private static func report(appID: String? = nil) -> TrafficReport {
        TrafficReport(
            range: .h24, appID: appID,
            samples: [TrafficSample(bucketStart: start, bytesIn: 10, bytesOut: 20, connections: 3, denied: 1),
                      TrafficSample(bucketStart: start.addingTimeInterval(300), bytesIn: 5, bytesOut: 0, connections: 1, denied: 0)],
            totals: TrafficTotals(bytesIn: 15, bytesOut: 20, connections: 4, denied: 1),
            topApps: [AppTraffic(app: app, bytesIn: 15, bytesOut: 20)],
            topDestinations: [DestinationStat(host: "=evil.example", countryCode: "DE", connections: 4, denied: true)],
            countries: [CountryStat(countryCode: "DE", country: "Germany", connections: 4, denied: 1, bytes: 35)])
    }

    @Test func seriesCSV() throws {
        let text = String(decoding: try TrafficExporter.data(for: .seriesCSV, report: Self.report()), as: UTF8.self)
        let at = Self.start.formatted(.iso8601), next = Self.start.addingTimeInterval(300).formatted(.iso8601)
        #expect(text == "bucket_start,bytes_in,bytes_out,connections,denied\r\n\(at),10,20,3,1\r\n\(next),5,0,1,0\r\n")
    }

    @Test func applicationsCSV() throws {
        let text = String(decoding: try TrafficExporter.data(for: .applicationsCSV, report: Self.report()), as: UTF8.self)
        #expect(text == "application,identifier,bytes_in,bytes_out,bytes_total\r\n\"Mail, Inc\",\(Self.app.id),15,20,35\r\n")
    }

    @Test func destinationsCSV() throws {
        let text = String(decoding: try TrafficExporter.data(for: .destinationsCSV, report: Self.report()), as: UTF8.self)
        #expect(text == "kind,name,country_code,connections,denied\r\ndestination,'=evil.example,DE,4,yes\r\ncountry,Germany,DE,4,1\r\n")
    }

    @Test func reportJSON() throws {
        let data = try TrafficExporter.data(for: .reportJSON, report: Self.report(appID: Self.app.id), now: Self.start)
        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(Set(object.keys) == ["generatedAt", "range", "rangeTitle", "applicationFilter", "totals", "samples", "applications",
                                     "destinations", "countries"])
        #expect(object["range"] as? String == TrafficRange.h24.label)
        #expect(object["applicationFilter"] as? String == Self.app.id)
        let totals = try #require(object["totals"] as? [String: Any])
        #expect(totals["bytesIn"] as? Int == 15 && totals["denied"] as? Int == 1)
        let apps = try #require(object["applications"] as? [[String: Any]])
        #expect(Set(apps[0].keys) == ["id", "name", "bundleID", "bytesIn", "bytesOut"])
        let samples = try #require(object["samples"] as? [[String: Any]])
        #expect(samples[0]["bucketStart"] as? String == Self.start.formatted(.iso8601))
        let text = String(decoding: data, as: UTF8.self)
        #expect(text.hasPrefix("{\n  \"applicationFilter\""))
        let all = try JSONSerialization.jsonObject(with: try TrafficExporter.data(for: .reportJSON, report: Self.report(), now: Self.start)) as? [String: Any]
        #expect(all?["applicationFilter"] == nil)
    }

    @Test func fileNamesAndMenu() {
        #expect(TrafficExporter.fileName(for: .seriesCSV, report: Self.report()) == "eNGF-traffic-\(TrafficRange.h24.label)-over-time.csv")
        #expect(TrafficExporter.fileName(for: .reportJSON, report: Self.report(appID: "x")) == "eNGF-traffic-\(TrafficRange.h24.label)-app-report.json")
        #expect(TrafficExportKind.allCases.map(\.menuTitle) == ["Traffic Over Time (CSV)…", "Applications (CSV)…",
                                                              "Destinations and Countries (CSV)…", "Full Report (JSON)…"])
        #expect(TrafficExportKind.allCases.map(\.systemImage) == ["tablecells", "tablecells", "tablecells", "curlybraces"])
        #expect(TrafficExportKind.reportJSON.contentType == .json && TrafficExportKind.seriesCSV.contentType == .commaSeparatedText)
    }

    @Test func printedTables() {
        let tables = TrafficExporter.printed(Self.report())
        #expect(tables.map(\.title) == ["eNGF Traffic, \(TrafficRange.h24.title): Applications", "eNGF Traffic, \(TrafficRange.h24.title): Destinations"])
        #expect(tables[1].rows == [["=evil.example", "DE", "4", "Yes"]])
    }

    @Test(arguments: TrafficRange.allCases) func bucketsEndWhereTheNextStarts(range: TrafficRange) {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let samples = [TrafficSample(bucketStart: Self.start, bytesIn: 1), TrafficSample(bucketStart: Self.start.addingTimeInterval(60), bytesIn: 2)]
        let data = TrafficChartData(range: range, samples: samples.reversed(), calendar: calendar)
        #expect(data.buckets.map(\.start) == samples.map(\.bucketStart))
        #expect(data.buckets[0].end == samples[1].bucketStart)
        let last = data.buckets[1].end
        switch range {
        case .m12: #expect(last == calendar.date(byAdding: .month, value: 1, to: samples[1].bucketStart))
        case .d7, .d30: #expect(last == calendar.date(byAdding: .day, value: 1, to: samples[1].bucketStart))
        default: #expect(last == samples[1].bucketStart.addingTimeInterval(TimeInterval(range.resolution.rawValue)))
        }
        #expect(data.hasBytes)
        #expect(data.bucket(at: Self.start.addingTimeInterval(30))?.start == Self.start)
        #expect(data.bucket(at: Self.start.addingTimeInterval(-1)) == nil)
        #expect(data.accessibilityLabel(for: data.buckets[0]) == data.title(for: data.buckets[0]))
    }

    @Test func titlesAndAxesFollowTheRange() {
        let d = Self.start
        let expected: [(TrafficRange, String, Calendar.Component, Int, Bool, Date.FormatStyle)] = [
            (.m5, d.formatted(.dateTime.hour().minute().second()), .minute, 1, false, .dateTime.hour().minute()),
            (.m15, d.formatted(.dateTime.hour().minute()), .minute, 3, false, .dateTime.hour().minute()),
            (.h1, d.formatted(.dateTime.hour().minute()), .minute, 10, false, .dateTime.hour().minute()),
            (.h24, d.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated).hour().minute()), .hour, 4, false, .dateTime.hour().minute()),
            (.d7, d.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated)), .day, 1, true, .dateTime.weekday(.abbreviated)),
            (.d30, d.formatted(.dateTime.weekday(.abbreviated).day().month(.abbreviated)), .day, 5, true, .dateTime.day().month(.abbreviated)),
            (.m12, d.formatted(.dateTime.month(.wide).year()), .month, 1, true, .dateTime.month(.abbreviated)),
        ]
        for (range, title, component, count, centered, label) in expected {
            let data = TrafficChartData(range: range, samples: [TrafficSample(bucketStart: d)])
            #expect(data.title(for: data.buckets[0]) == title)
            #expect(data.axis.component == component && data.axis.count == count && data.axis.centered == centered)
            #expect(data.axisLabel == label)
            #expect(!data.hasBytes)
        }
    }
}
