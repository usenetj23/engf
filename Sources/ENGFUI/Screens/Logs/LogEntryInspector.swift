import SwiftUI
import AppKit
import ENGFCore

struct LogEntryInspector: View {
    @Environment(AppModel.self) private var model
    let entry: LogEntry?
    var onFilter: (LogField, String) -> Void = { _, _ in }
    var onAlso: (LogField, String) -> Void = { _, _ in }

    private func row(_ title: String, _ field: LogField, in entry: LogEntry) -> some View {
        LabeledContent(title) { Text(entry.displayValue(of: field)).textSelection(.enabled) }
            .contextMenu {
                Button("Show Only \(field.title) “\(entry.displayValue(of: field))”") { onFilter(field, entry.value(of: field)) }
                Button("Also Show \(field.title) “\(entry.displayValue(of: field))”") { onAlso(field, entry.value(of: field)) }
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(entry.displayValue(of: field), forType: .string)
                }
            }
    }

    var body: some View {
        if let entry {
            Form {
                Section("Entry") {
                    LabeledContent("Time") { Text(entry.at, format: .dateTime.year().month().day().hour().minute().second()) }
                    LabeledContent("Action", value: entry.action == .allow ? "Allowed" : "Blocked")
                    row("Reason", .reason, in: entry)
                    if let route = entry.route {
                        LabeledContent("Route") { Text(route.text).textSelection(.enabled) }.help(route.explanation)
                        if let ruleID = route.ruleID, let rule = model.rules.first(where: { $0.id == ruleID }) {
                            LabeledContent("Route Rule") { Text(RuleSentence.make(rule, appGroups: model.appGroups, routeText: model.routeText, serverText: model.serverText)).lineLimit(2) }
                        }
                    }
                }
                Section("Application") {
                    row("Name", .application, in: entry)
                    LabeledContent("Identifier") { Text(entry.appID).textSelection(.enabled).lineLimit(3) }
                    if !entry.startedFrom.isEmpty {
                        LabeledContent("Started From") { ProcessChainText(paths: entry.startedFrom).textSelection(.enabled) }
                    }
                }
                Section("Destination") {
                    row("Host", .host, in: entry)
                    if let service = ServiceNames.name(of: entry.host) { LabeledContent("Service", value: service).textSelection(.enabled) }
                    row("Address", .address, in: entry)
                    row("Port", .port, in: entry)
                    row("Protocol", .transport, in: entry)
                    row("Direction", .direction, in: entry)
                    if !entry.interface.isEmpty { row("Interface", .interface, in: entry) }
                    if !entry.country.isEmpty { row("Country", .country, in: entry) }
                }
                Section {
                    if let connection = model.connectionForNewRule(entry) {
                        Button("Create Rule…") { model.presentNewRuleEditor(for: connection) }
                    }
                    Button("Block This Destination") { model.blockHost(entry.host) }
                    if let connection = model.connection(for: entry) { TemporaryConnectionMenu(model: model, connection: connection) }
                    Button("Show in Network Monitor") { model.navigate(to: .networkMonitor, search: entry.host) }
                    Button("Capture Packets…") { model.draftCapture(ip: entry.ip, port: entry.port) }
                        .disabled(IPAddress(entry.ip) == nil)
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(LogEntry.csv([entry]), forType: .string)
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView("No Entry Selected", systemImage: "sidebar.trailing")
        }
    }
}
