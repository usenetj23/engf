import Foundation
import ENGFCore

struct ReportBlock: Hashable, Identifiable {
    var title: String
    var headers: [String]
    var rows: [[String]]
    var id: String { title }
    var lines: Int { rows.count + 3 }
}

enum ReportLayout {
    static let changeRows = 5
    static let margin: CGFloat = 40
    static let lineHeight: CGFloat = 15
    static let headerHeight: CGFloat = 96

    static func signed(_ delta: Int64) -> String {
        (delta > 0 ? "+" : delta < 0 ? "-" : "") + Formatting.bytes(delta.magnitude)
    }
    static func signed(_ delta: Int) -> String { (delta > 0 ? "+" : delta < 0 ? "-" : "") + Formatting.count(abs(delta)) }
    static func percent(_ value: Double?) -> String { value.map { String(format: "%+.0f%%", $0) } ?? "" }

    static func blocks(_ report: ReportModel) -> [ReportBlock] {
        var result: [ReportBlock] = []
        let t = report.totals
        result.append(ReportBlock(title: tr("Totals"), headers: [tr("Allowed"), tr("Blocked"), tr("Received"), tr("Sent")],
                                  rows: [[Formatting.count(report.allowed), Formatting.count(report.blocked),
                                          Formatting.bytes(t.bytesIn), Formatting.bytes(t.bytesOut)]]))
        func top(_ title: String, _ name: String, _ entries: [PeriodEntry]) {
            result.append(ReportBlock(title: title, headers: [name, tr("Data"), tr("Connections")],
                                      rows: entries.map { [$0.name, Formatting.bytes($0.bytes), Formatting.count($0.connections)] }))
        }
        top(tr("Top applications"), tr("Application"), report.topApps)
        top(tr("Top servers"), tr("Server"), report.topHosts)
        top(tr("Top countries"), tr("Country"), report.topCountries)
        result.append(ReportBlock(title: tr("Blocked by"), headers: [tr("Decided by"), tr("Connections")],
                                  rows: report.blockedByRule.prefix(ReportModel.topLimit).map { [$0.label, Formatting.count($0.count)] }))
        result.append(ReportBlock(title: tr("Findings"), headers: [tr("Kind"), tr("Count")],
                                  rows: report.findings.map { [$0.label, Formatting.count($0.count)] }))
        if let audit = report.audit { result.append(contentsOf: auditBlocks(audit)) }
        if let benchmark = report.benchmark { result.append(contentsOf: benchmarkBlocks(benchmark)) }
        if !report.configurationChanges.isEmpty {
            result.append(ReportBlock(title: tr("Configuration changes"), headers: [tr("Day"), tr("Versions"), tr("Made by")],
                                      rows: report.configurationChanges.map {
                                          [$0.day.formatted(date: .abbreviated, time: .omitted), Formatting.count($0.versions),
                                           ConfigurationSource.titles($0.sources)]
                                      }))
        }
        result.append(contentsOf: changeBlocks(report.comparison))
        return result
    }

    static func auditBlocks(_ audit: ReportAudit) -> [ReportBlock] {
        let score = audit.score.map { score in
            [[tr("\(score) of 100"), audit.postureScore.map { tr("\($0) of 85") } ?? "", audit.findingsScore.map { signed($0) } ?? ""]]
        } ?? [[tr("Not computed yet"), "", ""]]
        var result = [ReportBlock(title: tr("Security audit"), headers: [tr("Score"), tr("Protection"), tr("Findings")], rows: score),
                      ReportBlock(title: tr("Findings by severity"), headers: [tr("Severity"), tr("Findings")],
                                  rows: audit.bySeverity.map { [$0.label, Formatting.count($0.count)] })]
        guard let checked = audit.macCheckedAt else {
            result.append(ReportBlock(title: tr("This Mac"), headers: [tr("Setting"), tr("Status")],
                                      rows: [[tr("Not read yet: open the Security Audit to read it"), ""]]))
            return result
        }
        let read = checked.formatted(date: .abbreviated, time: .shortened)
        result.append(ReportBlock(title: audit.macAttention == 0 ? tr("This Mac: nothing needs attention, read \(read)")
                                      : tr("This Mac: \(audit.macAttention) settings need attention, read \(read)"),
                                  headers: [tr("Setting"), tr("Status")],
                                  rows: audit.macRows.map { [$0.detail.isEmpty ? $0.title : "\($0.title): \($0.detail)", $0.status] }))
        return result
    }

    static func benchmarkBlocks(_ benchmark: ReportBenchmark) -> [ReportBlock] {
        let read = benchmark.checkedAt.formatted(date: .abbreviated, time: .shortened)
        var result = [ReportBlock(title: tr("Mac Benchmark: \(benchmark.name), run \(read)"), headers: [tr("Level"), tr("Score"), tr("Passed"), tr("Not read")],
                                  rows: benchmark.levels.map { level in
                                      [level.title, level.percent.map { "\($0)%" } ?? tr("No score"),
                                       tr("\(Formatting.count(level.passed)) of \(Formatting.count(level.checked))"), Formatting.count(level.unreadable)]
                                  })]
        if !benchmark.failed.isEmpty {
            result.append(ReportBlock(title: tr("Mac Benchmark: failed"), headers: [tr("CIS"), tr("Recommendation"), tr("Level")],
                                      rows: benchmark.failed.map { [$0.cis, $0.title, String($0.level)] }))
        }
        return result
    }

    private enum ChangeSubject {
        case applications, servers, countries

        var title: String {
            switch self { case .applications: tr("Applications"); case .servers: tr("Servers"); case .countries: tr("Countries") }
        }

        func heading(_ kind: ChangeKind) -> String {
            switch (self, kind) {
            case (.applications, .new): tr("Changes, applications: new")
            case (.applications, .gone): tr("Changes, applications: gone")
            case (.applications, .grew): tr("Changes, applications: grew")
            case (.applications, .shrank): tr("Changes, applications: shrank")
            case (.applications, .unchanged): tr("Changes, applications: unchanged")
            case (.servers, .new): tr("Changes, servers: new")
            case (.servers, .gone): tr("Changes, servers: gone")
            case (.servers, .grew): tr("Changes, servers: grew")
            case (.servers, .shrank): tr("Changes, servers: shrank")
            case (.servers, .unchanged): tr("Changes, servers: unchanged")
            case (.countries, .new): tr("Changes, countries: new")
            case (.countries, .gone): tr("Changes, countries: gone")
            case (.countries, .grew): tr("Changes, countries: grew")
            case (.countries, .shrank): tr("Changes, countries: shrank")
            case (.countries, .unchanged): tr("Changes, countries: unchanged")
            }
        }
    }

    static func changeBlocks(_ comparison: PeriodComparison) -> [ReportBlock] {
        guard comparison.hasPrevious else {
            return [ReportBlock(title: tr("Changes"), headers: [tr("Compared with the period before")], rows: [[tr("No data for the previous period")]])]
        }
        var result: [ReportBlock] = []
        for (subject, dimension) in [(ChangeSubject.applications, comparison.apps), (ChangeSubject.servers, comparison.hosts), (ChangeSubject.countries, comparison.countries)] {
            for kind in [ChangeKind.new, .gone, .grew, .shrank] {
                let rows = dimension.list(kind).prefix(changeRows).map { c in
                    [c.name, Formatting.bytes(c.bytesNow), signed(c.bytesDelta) + (c.bytesPercent == nil ? "" : " (\(percent(c.bytesPercent)))"),
                     Formatting.count(c.connectionsNow), signed(c.connectionsDelta) + (c.connectionsPercent == nil ? "" : " (\(percent(c.connectionsPercent)))")]
                }
                guard !rows.isEmpty else { continue }
                result.append(ReportBlock(title: subject.heading(kind),
                                          headers: [subject.title, tr("Data now"), tr("Data change"), tr("Connections now"), tr("Connection change")], rows: Array(rows)))
            }
        }
        return result
    }

    static func pages(_ blocks: [ReportBlock], paper: ReportPaper) -> [[ReportBlock]] {
        let usable = paper.size.height - 2 * margin - 24
        let first = max(Int((usable - headerHeight) / lineHeight), 6)
        let rest = max(Int(usable / lineHeight), 6)
        var pages: [[ReportBlock]] = [[]]
        var left = first
        for var block in blocks {
            while true {
                let capacity = pages.count == 1 ? first : rest
                if block.lines <= left { pages[pages.count - 1].append(block); left -= block.lines; break }
                if block.lines <= capacity || left < 5 {
                    pages.append([]); left = rest
                    continue
                }
                let fit = left - 3
                var head = block; head.rows = Array(block.rows.prefix(fit))
                pages[pages.count - 1].append(head)
                block.rows = Array(block.rows.dropFirst(fit)); block.title = tr("\(block.title) (continued)")
                pages.append([]); left = rest
            }
        }
        return pages.filter { !$0.isEmpty }
    }
}
