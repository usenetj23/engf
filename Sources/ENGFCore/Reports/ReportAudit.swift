import Foundation

public struct ReportMacRow: Sendable, Hashable {
    public var title: String
    public var detail: String
    public var status: String
    var rank: Int
}

public struct ReportAudit: Sendable, Hashable {
    public var score: Int?
    public var postureScore: Int?
    public var findingsScore: Int?
    public var bySeverity: [ReportCount]
    public var macCheckedAt: Date?
    public var macRows: [ReportMacRow]
    public var macAttention: Int

    public static func build(audit: SecurityAudit?, macCheck: MacCheck?, alerts: [SecurityAlert], interval: DateInterval) -> ReportAudit {
        var counts: [AlertSeverity: Int] = [:]
        for alert in alerts where alert.occurredAt >= interval.start && alert.occurredAt < interval.end { counts[alert.severity, default: 0] += 1 }
        let bySeverity = AlertSeverity.allCases.sorted(by: >).map { ReportCount(label: $0.title, count: counts[$0] ?? 0) }
        let rows = macCheck.map(macRows) ?? []
        return ReportAudit(score: audit?.score, postureScore: audit?.postureScore, findingsScore: audit?.findingsScore,
                           bySeverity: bySeverity, macCheckedAt: macCheck?.checkedAt, macRows: rows,
                           macAttention: macCheck?.attentionCount ?? 0)
    }

    static func macRows(_ check: MacCheck) -> [ReportMacRow] {
        let exposure = check.exposure.map { item in
            let status = switch item.state {
            case .unknown: tr("Unknown")
            case .inOrder: tr("In order")
            case .attention: item.needsAttention ? title(item.weight) : tr("Information##severity")
            }
            return ReportMacRow(title: item.title, detail: item.detail, status: status,
                                rank: item.needsAttention ? 10 + item.weight.rawValue : item.state == .attention ? 1 : 0)
        }
        let system = check.system.map { item in
            let needs = MacCheck.needsAttention(item)
            let status = item.status == .skipped ? tr("Unknown") : needs ? title(item.severity) : tr("In order")
            return ReportMacRow(title: item.title, detail: reportDetail(item), status: status, rank: needs ? 10 + item.severity.rank : 0)
        }
        return (exposure + system).enumerated().sorted { ($0.element.rank, -$0.offset) > ($1.element.rank, -$1.offset) }.map(\.element)
    }

    static func reportDetail(_ item: SecurityCheckItem) -> String {
        guard item.id == "wifi", item.status != .skipped else { return item.detail }
        switch item.status {
        case .pass: return tr("Connected with WPA protection")
        case .fail: return tr("Connected to an open network: traffic is unencrypted")
        default: return tr("Connected, the security mode is unknown")
        }
    }

    private static func title(_ severity: Severity) -> String {
        switch severity {
        case .critical: tr("Critical")
        case .high: tr("High")
        case .medium: tr("Medium")
        case .low: tr("Low")
        case .info: tr("Info")
        }
    }

    private static func title(_ weight: MacExposureWeight) -> String {
        switch weight {
        case .high: tr("High")
        case .medium: tr("Medium")
        case .low: tr("Low")
        case .info: tr("Information##severity")
        }
    }
}
