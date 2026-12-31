import Foundation
import ENGFCore

nonisolated struct LogEvent: Identifiable, Hashable {
    enum Source: String, Hashable {
        case connection, finding, configuration

        var title: String {
            switch self {
            case .connection: tr("Network")
            case .finding: tr("Alarm")
            case .configuration: tr("Configuration")
            }
        }

        var symbol: String {
            switch self {
            case .connection: "arrow.left.arrow.right"
            case .finding: "bell"
            case .configuration: "gearshape"
            }
        }
    }

    var id: String
    var time: Date
    var source: Source
    var title: String
    var subject: String
    var detail: String
    var kind: SecurityAlertKind?
    var severity: AlertSeverity?
    var entry: LogEntry?
    var recorded = ""
    var ruleID: UUID?

    static let inspectionKinds: Set<SecurityAlertKind> = [.idsMatch, .protocolMismatch, .weakTls]

    init(id: String, time: Date, source: Source, title: String, subject: String, detail: String, kind: SecurityAlertKind? = nil) {
        self.id = id; self.time = time; self.source = source; self.title = title
        self.subject = subject; self.detail = detail; self.kind = kind
    }

    init(_ entry: LogEntry) {
        self.init(id: "c\(entry.id)", time: entry.at, source: .connection,
                  title: entry.action == .allow ? tr("Allowed") : tr("Blocked"),
                  subject: "\(entry.appName), \(entry.host):\(PortServices.display(entry.port))", detail: entry.reason)
        self.entry = entry
    }

    init?(finding record: AuditLog.Record) {
        guard record.event == "finding", let finding = AuditLog.Finding.parse(record.detail) else { return nil }
        self.init(id: "a\(record.sequence)", time: record.time, source: .finding, title: finding.severity.title,
                  subject: finding.subject, detail: finding.kind.title, kind: finding.kind)
        recorded = finding.subject
        severity = finding.severity
    }

    init?(configuration record: AuditLog.Record, ruleText: (UUID) -> String?) {
        guard record.event != "finding" else { return nil }
        var subject = record.detail
        var ruleID: UUID?
        var recorded = record.detail
        if record.event.hasPrefix("rule "), let word = record.detail.split(separator: " ", maxSplits: 1).first,
           let id = UUID(uuidString: String(word)) {
            subject = ruleText(id) ?? tr("Rule \(String(word.prefix(8)))")
            ruleID = id
            recorded = String(record.detail.dropFirst(word.count)).trimmingCharacters(in: .whitespaces)
        }
        self.init(id: "a\(record.sequence)", time: record.time, source: .configuration,
                  title: shown(record.event.prefix(1).uppercased() + record.event.dropFirst()), subject: subject, detail: "")
        self.ruleID = ruleID
        self.recorded = recorded
    }

    static func prettyJSON(_ text: String) -> String? {
        guard let data = text.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data),
              let pretty = try? JSONSerialization.data(withJSONObject: object, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        else { return nil }
        return String(decoding: pretty, as: UTF8.self)
    }

    var fullDetail: String { Self.prettyJSON(recorded) ?? recorded }

    var facts: [(title: String, value: String)] {
        var result: [(String, String)] = []
        switch source {
        case .connection: break
        case .finding:
            if let severity { result.append((tr("Severity"), severity.title)) }
            result.append((tr("Kind"), kind?.title ?? detail))
            result.append((tr("Subject"), shown(subject)))
        case .configuration:
            result.append((tr("Event"), shown(title)))
            if !subject.isEmpty { result.append((ruleID == nil ? tr("Detail") : tr("Rule"), shown(subject))) }
        }
        return result
    }

    var text: String {
        if let entry { return LogEntry.csv([entry]) }
        let parts = [time.formatted(.iso8601), source.title, title, subject, detail].filter { !$0.isEmpty }
        return parts.joined(separator: "\t")
    }

    func matches(_ text: String) -> Bool {
        let needle = text.trimmingCharacters(in: .whitespaces)
        guard !needle.isEmpty else { return true }
        return [title, subject, detail, source.title, shown(title), shown(subject), shown(detail)].contains { $0.localizedCaseInsensitiveContains(needle) }
    }

    static func newestFirst(_ events: [LogEvent]) -> [LogEvent] {
        events.sorted { ($0.time, $0.id) > ($1.time, $1.id) }
    }
}
