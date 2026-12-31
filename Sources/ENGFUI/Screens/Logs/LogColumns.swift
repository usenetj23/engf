import AppKit
import SwiftUI
import ENGFCore

struct LogColumns {
    let model: AppModel

    private static let routeHelp = tr("How a connection that a rule routes really left the Mac: the interface the proxy bound, or direct or blocked when that interface was unavailable. Empty when no rule routed it")

    var all: [OutlineColumn<LogRow>] {
        let features = model.features
        return [
            column("time", tr("Time"), 150, min: 110, order: .time) { .text($0.at.formatted(.dateTime.month().day().hour().minute().second())) },
            column("action", tr("Action"), 90, min: 80, order: .action, action),
            column("application", tr("Application"), 150, min: 100, order: .application),
            column("destination", tr("Destination"), 240, min: 160, order: .host) { .text($0.host, help: $0.ip) },
            column("port", tr("Port"), 100, min: 60, order: .port),
            column("direction", tr("Direction"), CellContent.directionWidth, min: CellContent.directionMinimum, order: .direction) { .direction($0.direction.matcher) },
            column("reason", tr("Reason"), 220, min: 120, order: .reason) { .text(shown($0.reason), help: shown($0.reason)) },
            column("route", tr("Route"), 130, min: 70, help: Self.routeHelp, order: .route) { .text($0.route.map { shown($0.text) } ?? "", help: $0.route.map { shown($0.explanation) }) },
            column("ruleID", tr("Rule ID"), 76, min: 66, order: nil, ruleID),
            column("address", tr("Address"), 110, isShown: false, order: .address),
            column("transport", tr("Protocol"), 70, isShown: false, order: .transport),
            column("interface", tr("Interface"), 80, isShown: false, order: .interface),
            column("country", tr("Country"), 70, isShown: false, isAvailable: features.locations, order: .country),
            column("owner", tr("Network"), 160, isShown: false, isAvailable: features.owner, order: nil),
            column("reputation", tr("Reputation"), 80, isShown: false, isAvailable: features.reputation, order: nil),
            column("localPort", tr("Local Port"), 70, isShown: false, order: .localPort),
            column("startedBy", tr("Started By"), 120, isShown: false, order: nil),
            column("startedFrom", tr("Started From"), 200, isShown: false, order: nil, startedFrom),
            column("pid", "PID", 60, isShown: false, order: .pid),
            column("user", tr("User"), 90, isShown: false, order: nil),
            column("bundleID", tr("Bundle ID"), 180, isShown: false, order: .bundleID),
            column("signature", tr("Signature"), 200, isShown: false, order: .signature),
            column("path", tr("Path"), 260, isShown: false, order: .path),
        ]
    }

    static func field(of id: String) -> LogField? {
        id == "destination" ? .host : LogField(rawValue: id)
    }

    func text(_ id: String, _ entry: LogEntry) -> String {
        if let field = Self.field(of: id) { return shown(entry.displayValue(of: field)) }
        return switch id {
        case "time": entry.at.formatted(date: .abbreviated, time: .standard)
        case "action": entry.action == .allow ? tr("Allowed") : tr("Blocked")
        case "route": entry.route.map { shown($0.text) } ?? ""
        case "ruleID": entry.ruleID.map { String($0.uuidString.prefix(8)) } ?? ""
        case "owner": model.ownerDatabase.owner(ip: entry.ip)?.organization ?? ""
        case "reputation":
            [ThreatIntelVerdict.Status.malicious, .suspicious, .clean]
                .first(where: model.reputationAnswers(forIP: entry.ip).map(\.status).contains).map(VirusTotalVerdict.title) ?? ""
        case "localPort": entry.localPort == 0 ? "" : String(entry.localPort)
        case "pid": entry.pid == 0 ? "" : String(entry.pid)
        case "user": entry.userID.map { id in getpwuid(id).map { String(cString: $0.pointee.pw_name) } ?? String(id) } ?? ""
        case "bundleID": entry.bundleID
        case "signature": shown(entry.signature)
        case "path": entry.path
        case "startedBy": entry.startedByName
        case "startedFrom": entry.startedFrom.map(LogEntry.programName).joined(separator: ", ")
        default: ""
        }
    }

    private func column(_ id: String, _ title: String, _ ideal: CGFloat, min: CGFloat = 44, isShown: Bool = true, isAvailable: Bool = true,
                        help: String? = nil, order: LogIndex.Order?, _ content: ((LogEntry) -> CellContent)? = nil) -> OutlineColumn<LogRow> {
        OutlineColumn(id: id, title: title, ideal: ideal, min: min, isShownByDefault: isShown, isAvailable: isAvailable, help: help,
                      order: order.map { LogRow.comparator($0) }) { row in
            guard let entry = row.entry else { return CellContent() }
            if let content { return content(entry) }
            let text = text(id, entry)
            return CellContent(parts: text.isEmpty ? [] : [.text(text)], truncatesMiddle: !isShown, help: text.isEmpty ? nil : text)
        }
    }

    private func action(_ entry: LogEntry) -> CellContent {
        let color = NSColor(entry.action == .allow ? Theme.allowed : Theme.denied)
        return CellContent(parts: [.symbol(entry.action.symbolName, color: color), .text(text("action", entry), color: color)])
    }

    private func startedFrom(_ entry: LogEntry) -> CellContent {
        let names = entry.startedFrom.map(LogEntry.programName)
        let parts = names.enumerated().flatMap { index, name -> [CellContent.Part] in
            index == 0 ? [.text(name)] : [.symbol("chevron.left", color: .tertiaryLabelColor, size: 9), .text(name)]
        }
        return CellContent(parts: parts, truncatesMiddle: true, help: names.isEmpty ? nil : entry.startedFrom.joined(separator: "\n"),
                           label: names.dropFirst().reduce(names.first ?? "") { tr("\($0), started from \($1)") })
    }

    private func ruleID(_ entry: LogEntry) -> CellContent {
        guard let id = entry.ruleID else { return CellContent() }
        let text = text("ruleID", entry)
        guard let rule = model.rule(id: id) else { return .text(text, color: .secondaryLabelColor, font: .monospaced, help: tr("This rule no longer exists")) }
        return CellContent(parts: [.link(text, font: .monospaced, .init(id: "rule", label: tr("Show rule \(text)")))], help: model.ruleSentence(rule))
    }
}
