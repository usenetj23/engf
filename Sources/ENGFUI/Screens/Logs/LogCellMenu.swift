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
            let shown = ENGFCore.shown(entry.displayValue(of: field))
            Button(tr("Show Only \(field.title) “\(shown)”")) { query = query.filtering(field, to: value) }
                .disabled(query.values(of: field) == [value])
            Button(tr("Also Show \(field.title) “\(shown)”")) { query = query.including(field, value) }
                .disabled(query.values(of: field).isEmpty || query.values(of: field).contains(value))
        } else {
            Button(entry.action == .allow ? tr("Show Only Allowed") : tr("Show Only Blocked")) { query.action = entry.action }
                .disabled(query.action == entry.action)
        }
        Divider()
        Button(tr("Filter Everything by This App"), systemImage: "viewfinder.circle") {
            model.filterEverything(byApp: entry.appID, name: entry.appName)
        }
        if !entry.country.isEmpty, entry.country != "LAN", entry.country != "??" {
            Button(tr("Filter Everything by This Country"), systemImage: "viewfinder.circle") { model.filterEverything(byCountry: entry.country) }
        }
        Divider()
        Button(tr("Copy Cell")) { copy(text) }
        Button(tr("Copy Row")) { copy(LogEntry.csv([entry])) }
        if let connection = model.connectionForNewRule(entry) {
            Divider()
            Button(tr("Create Rule…")) { model.presentNewRuleEditor(for: connection) }
        }
        if let connection = model.connection(for: entry) {
            Divider()
            TemporaryConnectionMenu(model: model, connection: connection)
        }
        if field == .host || field == .address {
            Divider()
            Button(tr("Block This Destination")) { model.blockHost(entry.host) }
            Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor, search: entry.host) }
            NetworkObjectItems(entries: [field == .host ? entry.host : entry.ip])
            if model.virusTotalReady {
                Button(tr("Check at VirusTotal…")) { onVirusTotal(field == .host ? entry.host : entry.ip) }
            }
        }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}
