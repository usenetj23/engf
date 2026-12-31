import AppKit
import UniformTypeIdentifiers
import ENGFCore

enum TrafficExportKind: CaseIterable, Identifiable {
    case seriesCSV, applicationsCSV, destinationsCSV, reportJSON

    var id: Self { self }

    private var isJSON: Bool { self == .reportJSON }

    private var names: (menu: String, file: String) {
        switch self {
        case .seriesCSV: (tr("Traffic Over Time (CSV)…"), "over-time")
        case .applicationsCSV: (tr("Applications (CSV)…"), "applications")
        case .destinationsCSV: (tr("Destinations and Countries (CSV)…"), "destinations")
        case .reportJSON: (tr("Full Report (JSON)…"), "report")
        }
    }

    var menuTitle: String { names.menu }
    var fileSuffix: String { names.file }

    var systemImage: String { isJSON ? "curlybraces" : "tablecells" }
    var contentType: UTType { isJSON ? .json : .commaSeparatedText }
    var fileExtension: String { isJSON ? "json" : "csv" }
}

enum TrafficExporter {
    static func data(for kind: TrafficExportKind, report: TrafficReport, now: Date = Date()) throws -> Data {
        try Localization.inEnglish {
            let table: PrintableTable
            switch kind {
            case .reportJSON: return try TrafficReportFile(report, at: now).encoded()
            case .seriesCSV: table = series(report)
            case .applicationsCSV: table = applications(report)
            case .destinationsCSV: table = destinations(report)
            }
            return Data(table.csv.utf8)
        }
    }

    static func fileName(for kind: TrafficExportKind, report: TrafficReport) -> String {
        let parts = ["eNGF-traffic", report.range.label] + (report.appID == nil ? [] : ["app"]) + [kind.fileSuffix]
        return parts.joined(separator: "-") + "." + kind.fileExtension
    }

    static func field(_ s: String) -> String { CSV.field(s) }

    private static func sheet(_ headers: [String], _ rows: [[String]]) -> PrintableTable {
        PrintableTable(title: "", headers: headers, rows: rows)
    }

    private static func series(_ report: TrafficReport) -> PrintableTable {
        sheet(["bucket_start", "bytes_in", "bytes_out", "connections", "denied"], report.samples.map { sample in
            [sample.bucketStart.formatted(.iso8601)] + [sample.bytesIn, sample.bytesOut].map(String.init)
                + [sample.connections, sample.denied].map(String.init)
        })
    }

    private static func applications(_ report: TrafficReport) -> PrintableTable {
        sheet(["application", "identifier", "bytes_in", "bytes_out", "bytes_total"], report.topApps.map { traffic in
            [traffic.app.name, traffic.app.id] + [traffic.bytesIn, traffic.bytesOut, traffic.total].map(String.init)
        })
    }

    private static func destinations(_ report: TrafficReport) -> PrintableTable {
        let hosts = report.topDestinations.map { stat in
            ["destination", stat.host, stat.countryCode, String(stat.connections), stat.denied ? "yes" : "no"]
        }
        let countries = report.countries.map { stat in
            ["country", stat.country, stat.countryCode, String(stat.connections), String(stat.denied)]
        }
        return sheet(["kind", "name", "country_code", "connections", "denied"], hosts + countries)
    }

    static func printed(_ r: TrafficReport) -> [PrintableTable] {
        [
            PrintableTable(title: tr("eNGF Traffic, \(r.range.title): Applications"), headers: [tr("Application"), tr("Received"), tr("Sent"), tr("Total")],
                           rows: r.topApps.map { [$0.app.name, Formatting.bytes($0.bytesIn), Formatting.bytes($0.bytesOut), Formatting.bytes($0.total)] }),
            PrintableTable(title: tr("eNGF Traffic, \(r.range.title): Destinations"), headers: [tr("Destination"), tr("Country"), tr("Connections"), tr("Denied")],
                           rows: r.topDestinations.map { [$0.host, $0.countryCode, String($0.connections), $0.denied ? tr("Yes") : tr("No")] }),
        ]
    }

    static func save(_ kind: TrafficExportKind, report: TrafficReport) -> ModelError? {
        let panel = NSSavePanel()
        panel.title = tr("Export Traffic")
        panel.prompt = tr("Export")
        panel.nameFieldStringValue = fileName(for: kind, report: report)
        panel.allowedContentTypes = [kind.contentType]
        (panel.canCreateDirectories, panel.isExtensionHidden) = (true, false)
        guard panel.runVisibly() == .OK, let url = panel.url else { return nil }
        do {
            try data(for: kind, report: report).write(to: url, options: .atomic)
        } catch {
            return ModelError(title: tr("Couldn’t export traffic"), message: error.localizedDescription)
        }
        return nil
    }
}

nonisolated private struct TrafficReportFile: Encodable {
    struct Totals: Encodable {
        let bytesIn: UInt64, bytesOut: UInt64, connections: Int, denied: Int
    }

    struct Sample: Encodable {
        let bucketStart: Date, bytesIn: UInt64, bytesOut: UInt64, connections: Int, denied: Int
        init(_ s: TrafficSample) {
            (bucketStart, bytesIn, bytesOut, connections, denied) = (s.bucketStart, s.bytesIn, s.bytesOut, s.connections, s.denied)
        }
    }

    struct Application: Encodable {
        let id: String, name: String, bundleID: String?, bytesIn: UInt64, bytesOut: UInt64
        init(_ t: AppTraffic) {
            (id, name, bundleID, bytesIn, bytesOut) = (t.app.id, t.app.name, t.app.bundleID, t.bytesIn, t.bytesOut)
        }
    }

    struct Destination: Encodable {
        let host: String, countryCode: String, connections: Int, denied: Bool
        init(_ d: DestinationStat) { (host, countryCode, connections, denied) = (d.host, d.countryCode, d.connections, d.denied) }
    }

    struct Country: Encodable {
        let countryCode: String, country: String, connections: Int, denied: Int, bytes: UInt64
        init(_ c: CountryStat) {
            (countryCode, country, connections, denied, bytes) = (c.countryCode, c.country, c.connections, c.denied, c.bytes)
        }
    }

    let applicationFilter: String?, applications: [Application], countries: [Country], destinations: [Destination]
    let generatedAt: Date, range: String, rangeTitle: String, samples: [Sample], totals: Totals

    init(_ report: TrafficReport, at now: Date) {
        generatedAt = now
        (range, rangeTitle, applicationFilter) = (report.range.label, report.range.title, report.appID)
        let t = report.totals
        totals = Totals(bytesIn: t.bytesIn, bytesOut: t.bytesOut, connections: t.connections, denied: t.denied)
        samples = report.samples.map(Sample.init)
        applications = report.topApps.map(Application.init)
        destinations = report.topDestinations.map(Destination.init)
        countries = report.countries.map(Country.init)
    }

    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}
