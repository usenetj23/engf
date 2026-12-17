import SwiftUI
import AppKit
import ENGFCore

struct LogCellMenu: View {
    @Environment(AppModel.self) private var model
    let entry: LogEntry
    let field: LogField?
    let text: String
    @Binding var query: LogQuery
    let onVirusTotal: (String) -> Void

    var body: some View {
        if let field {
            let value = entry.value(of: field)
            let shown = entry.displayValue(of: field)
            Button("Show Only \(field.title) “\(shown)”") { query = query.filtering(field, to: value) }
                .disabled(query.values(of: field) == [value])
            Button("Also Show \(field.title) “\(shown)”") { query = query.including(field, value) }
                .disabled(query.values(of: field).isEmpty || query.values(of: field).contains(value))
        } else {
            Button(entry.action == .allow ? "Show Only Allowed" : "Show Only Blocked") { query.action = entry.action }
                .disabled(query.action == entry.action)
        }
        Divider()
        Button("Filter Everything by This App", systemImage: "viewfinder.circle") {
            model.filterEverything(byApp: entry.appID, name: entry.appName)
        }
        if !entry.country.isEmpty, entry.country != "LAN", entry.country != "??" {
            Button("Filter Everything by This Country", systemImage: "viewfinder.circle") { model.filterEverything(byCountry: entry.country) }
        }
        Divider()
        Button("Copy Cell") { copy(text) }
        Button("Copy Row") { copy(LogEntry.csv([entry])) }
        if let connection = model.connectionForNewRule(entry) {
            Divider()
            Button("Create Rule…") { model.presentNewRuleEditor(for: connection) }
        }
        if let connection = model.connection(for: entry) {
            Divider()
            TemporaryConnectionMenu(model: model, connection: connection)
        }
        if field == .host || field == .address {
            Divider()
            Button("Block This Destination") { model.blockHost(entry.host) }
            Button("Show in Network Monitor") { model.navigate(to: .networkMonitor, search: entry.host) }
            if model.virusTotalReady {
                Button("Check at VirusTotal…") { onVirusTotal(field == .host ? entry.host : entry.ip) }
            }
        }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}
