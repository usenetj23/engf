import SwiftUI
import AppKit
import ENGFCore

struct LogEntryInspector: View {
    @Environment(AppModel.self) private var model
    let entry: LogEntry?
    var onFilter: (LogField, String) -> Void = { _, _ in }
    var onAlso: (LogField, String) -> Void = { _, _ in }

    private func row(_ title: String, _ field: LogField, in entry: LogEntry) -> some View {
        LabeledContent(title) { Text(shown(entry.displayValue(of: field))).textSelection(.enabled) }
            .contextMenu {
                Button(tr("Show Only \(field.title) “\(shown(entry.displayValue(of: field)))”")) { onFilter(field, entry.value(of: field)) }
                Button(tr("Also Show \(field.title) “\(shown(entry.displayValue(of: field)))”")) { onAlso(field, entry.value(of: field)) }
                Button(tr("Copy")) {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(entry.displayValue(of: field), forType: .string)
                }
                if field == .host || field == .address { NetworkObjectItems(entries: [entry.value(of: field)]) }
            }
    }

    var body: some View {
        if let entry {
            Form {
                Section(tr("Entry")) {
                    LabeledContent(tr("Time")) { Text(entry.at, format: .dateTime.year().month().day().hour().minute().second()) }
                    LabeledContent(tr("Action"), value: entry.action == .allow ? tr("Allowed") : tr("Blocked"))
                    row(tr("Reason"), .reason, in: entry)
                    if let route = entry.route {
                        LabeledContent(tr("Route")) { Text(shown(route.text)).textSelection(.enabled) }.help(shown(route.explanation))
                        if let ruleID = route.ruleID, let rule = model.rules.first(where: { $0.id == ruleID }) {
                            LabeledContent(tr("Route Rule")) { Text(RuleSentence.make(rule, appGroups: model.appGroups, routeText: model.routeText, serverText: model.serverText)).lineLimit(2) }
                        }
                    }
                }
                Section(tr("Application")) {
                    row(tr("Name"), .application, in: entry)
                    LabeledContent(tr("Identifier")) { Text(entry.appID).textSelection(.enabled).lineLimit(3) }
                    if !entry.startedFrom.isEmpty {
                        LabeledContent(tr("Started From")) { ProcessChainText(paths: entry.startedFrom).textSelection(.enabled) }
                    }
                }
                Section(tr("Destination")) {
                    row(tr("Host"), .host, in: entry)
                    if let service = ServiceNames.name(of: entry.host) { LabeledContent(tr("Service"), value: service).textSelection(.enabled) }
                    row(tr("Address"), .address, in: entry)
                    row(tr("Port"), .port, in: entry)
                    row(tr("Protocol"), .transport, in: entry)
                    row(tr("Direction"), .direction, in: entry)
                    if !entry.interface.isEmpty { row(tr("Interface"), .interface, in: entry) }
                    if !entry.country.isEmpty { row(tr("Country"), .country, in: entry) }
                }
                Section {
                    if let connection = model.connectionForNewRule(entry) {
                        Button(tr("Create Rule…")) { model.presentNewRuleEditor(for: connection) }
                    }
                    Button(tr("Block This Destination")) { model.blockHost(entry.host) }
                    if let connection = model.connection(for: entry) { TemporaryConnectionMenu(model: model, connection: connection) }
                    Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor, search: entry.host) }
                    Button(tr("Capture Packets…")) { model.draftCapture(ip: entry.ip, port: entry.port) }
                        .disabled(IPAddress(entry.ip) == nil)
                    Button(tr("Copy")) {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(LogEntry.csv([entry]), forType: .string)
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView(tr("No Entry Selected"), systemImage: "sidebar.trailing")
        }
    }
}
