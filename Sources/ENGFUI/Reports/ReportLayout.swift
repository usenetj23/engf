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
        result.append(ReportBlock(title: "Totals", headers: ["Allowed", "Blocked", "Received", "Sent"],
                                  rows: [[Formatting.count(report.allowed), Formatting.count(report.blocked),
                                          Formatting.bytes(t.bytesIn), Formatting.bytes(t.bytesOut)]]))
        func top(_ title: String, _ name: String, _ entries: [PeriodEntry]) {
            result.append(ReportBlock(title: title, headers: [name, "Data", "Connections"],
                                      rows: entries.map { [$0.name, Formatting.bytes($0.bytes), Formatting.count($0.connections)] }))
        }
        top("Top applications", "Application", report.topApps)
        top("Top servers", "Server", report.topHosts)
        top("Top countries", "Country", report.topCountries)
        result.append(ReportBlock(title: "Blocked by", headers: ["Decided by", "Connections"],
                                  rows: report.blockedByRule.prefix(ReportModel.topLimit).map { [$0.label, Formatting.count($0.count)] }))
        result.append(ReportBlock(title: "Findings", headers: ["Kind", "Count"],
                                  rows: report.findings.map { [$0.label, Formatting.count($0.count)] }))
        if let audit = report.audit { result.append(contentsOf: auditBlocks(audit)) }
        if let benchmark = report.benchmark { result.append(contentsOf: benchmarkBlocks(benchmark)) }
        if !report.configurationChanges.isEmpty {
            result.append(ReportBlock(title: "Configuration changes", headers: ["Day", "Versions", "Made by"],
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
            [["\(score) of 100", audit.postureScore.map { "\($0) of 85" } ?? "", audit.findingsScore.map { signed($0) } ?? ""]]
        } ?? [["Not computed yet", "", ""]]
        var result = [ReportBlock(title: "Security audit", headers: ["Score", "Protection", "Findings"], rows: score),
                      ReportBlock(title: "Findings by severity", headers: ["Severity", "Findings"],
                                  rows: audit.bySeverity.map { [$0.label, Formatting.count($0.count)] })]
        guard let checked = audit.macCheckedAt else {
            result.append(ReportBlock(title: "This Mac", headers: ["Setting", "Status"],
                                      rows: [["Not read yet: open the Security Audit to read it", ""]]))
            return result
        }
        let attention = switch audit.macAttention {
        case 0: "nothing needs attention"
        case 1: "1 setting needs attention"
        default: "\(Formatting.count(audit.macAttention)) settings need attention"
        }
        result.append(ReportBlock(title: "This Mac: \(attention), read \(checked.formatted(date: .abbreviated, time: .shortened))",
                                  headers: ["Setting", "Status"],
                                  rows: audit.macRows.map { [$0.detail.isEmpty ? $0.title : "\($0.title): \($0.detail)", $0.status] }))
        return result
    }

    static func benchmarkBlocks(_ benchmark: ReportBenchmark) -> [ReportBlock] {
        let read = benchmark.checkedAt.formatted(date: .abbreviated, time: .shortened)
        var result = [ReportBlock(title: "Mac Benchmark: \(benchmark.name), run \(read)", headers: ["Level", "Score", "Passed", "Not read"],
                                  rows: benchmark.levels.map { level in
                                      [level.title, level.percent.map { "\($0)%" } ?? "No score",
                                       "\(Formatting.count(level.passed)) of \(Formatting.count(level.checked))", Formatting.count(level.unreadable)]
                                  })]
        if !benchmark.failed.isEmpty {
            result.append(ReportBlock(title: "Mac Benchmark: failed", headers: ["CIS", "Recommendation", "Level"],
                                      rows: benchmark.failed.map { [$0.cis, $0.title, String($0.level)] }))
        }
        return result
    }

    static func changeBlocks(_ comparison: PeriodComparison) -> [ReportBlock] {
        guard comparison.hasPrevious else {
            return [ReportBlock(title: "Changes", headers: ["Compared with the period before"], rows: [["No data for the previous period"]])]
        }
        var result: [ReportBlock] = []
        for (label, dimension) in [("Applications", comparison.apps), ("Servers", comparison.hosts), ("Countries", comparison.countries)] {
            for kind in [ChangeKind.new, .gone, .grew, .shrank] {
                let rows = dimension.list(kind).prefix(changeRows).map { c in
                    [c.name, Formatting.bytes(c.bytesNow), signed(c.bytesDelta) + (c.bytesPercent == nil ? "" : " (\(percent(c.bytesPercent)))"),
                     Formatting.count(c.connectionsNow), signed(c.connectionsDelta) + (c.connectionsPercent == nil ? "" : " (\(percent(c.connectionsPercent)))")]
                }
                guard !rows.isEmpty else { continue }
                result.append(ReportBlock(title: "Changes, \(label.lowercased()): \(kind.title.lowercased())",
                                          headers: [label, "Data now", "Data change", "Connections now", "Connection change"], rows: Array(rows)))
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
                block.rows = Array(block.rows.dropFirst(fit)); block.title += " (continued)"
                pages.append([]); left = rest
            }
        }
        return pages.filter { !$0.isEmpty }
    }
}
