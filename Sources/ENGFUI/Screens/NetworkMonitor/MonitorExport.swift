import AppKit
import SwiftUI
import UniformTypeIdentifiers
import ENGFCore

struct MonitorExportMenu: View {
    @Environment(AppModel.self) private var model
    let vm: MonitorViewModel
    @AppStorage(MonitorTable.columnsKey) private var storedColumns = Data()

    private var rows: [MonitorRow] { vm.connectionRows }

    var body: some View {
        Menu {
            Button("Export CSV…", systemImage: "tablecells") {
                if let error = MonitorExport.save(rows, locations: model.settings.showLocations) { model.lastError = error }
            }
            Button("Print…", systemImage: "printer") {
                let columns = MonitorExport.Column.shown(MonitorTable.customization(from: storedColumns), locations: model.settings.showLocations)
                PrintableTable.print([MonitorExport.table(of: rows, columns: columns, raw: false)])
            }
        } label: {
            Label("Export", systemImage: "square.and.arrow.up")
        }
        .disabled(vm.groups.isEmpty)
        .help("Export or print the connections shown")
    }
}

enum MonitorExport {
    enum Column: String, CaseIterable {
        case server = "name", rule, location, port, sent, received, last, download = "rate", upload, ruleID, application, address, `protocol`, applicationProtocol, direction,
             localPort, interface, state, connections, total, firstSeen, decidedBy, owner, reputation, pid, user, bundleID,
             signature, path

        var title: String {
            switch self {
            case .server: "Server"
            case .download: "Download Rate"
            case .upload: "Upload Rate"
            case .ruleID: "Rule ID"
            case .localPort: "Local Port"
            case .firstSeen: "First Seen"
            case .decidedBy: "Decided By"
            case .owner: "Network Owner"
            case .pid: "PID"
            case .bundleID: "Bundle ID"
            case .applicationProtocol: "Application Protocol"
            default: rawValue.capitalized
            }
        }

        var isShownByDefault: Bool { [.server, .rule, .location, .port, .sent, .received, .last, .download, .upload, .ruleID].contains(self) }

        static func shown(_ customization: TableColumnCustomization<MonitorRow>, locations: Bool) -> [Column] {
            allCases.filter { column in
                if column == .location && !locations { return false }
                if column == .server { return true }
                let visibility = customization[visibility: column == .upload ? Column.download.rawValue : column.rawValue]
                return visibility == .visible || (visibility == .automatic && column.isShownByDefault)
            }
        }

        func value(_ row: MonitorRow, raw: Bool) -> String {
            func bytes(_ n: UInt64) -> String { raw ? String(n) : Formatting.bytes(n) }
            func date(_ d: Date) -> String { raw ? d.formatted(.iso8601) : d.formatted(date: .abbreviated, time: .shortened) }
            func rate(_ n: Double) -> String { raw ? String(Int(n)) : Formatting.rate(n) }
            switch self {
            case .download: return rate(row.rate.down)
            case .upload: return rate(row.rate.up)
            case .ruleID: return row.ruleIDText
            case .server: return row.title
            case .rule: return row.connection.map { $0.isDenied ? "Denied" : "Allowed" } ?? ""
            case .location: return row.location
            case .port: return raw ? String(row.port) : row.portText
            case .sent: return row.isListeningOnly ? "" : bytes(row.sent)
            case .received: return row.isListeningOnly ? "" : bytes(row.received)
            case .last: return row.isListeningOnly ? "" : date(row.lastSeen)
            case .application: return row.application
            case .address: return row.address
            case .protocol: return row.protocolName
            case .applicationProtocol: return row.applicationProtocol
            case .direction: return row.directionName
            case .localPort: return row.localPort == 0 ? "" : String(row.localPort)
            case .interface: return row.interfaceName
            case .state: return row.stateName
            case .connections: return String(row.connections)
            case .total: return row.isListeningOnly ? "" : bytes(row.total)
            case .firstSeen: return row.isListeningOnly ? "" : date(row.firstSeen)
            case .decidedBy: return row.decidedBy
            case .owner: return row.owner
            case .reputation: return row.reputationText
            case .pid: return row.pid == 0 ? "" : String(row.pid)
            case .user: return row.userName
            case .bundleID: return row.bundleID
            case .signature: return row.signature
            case .path: return row.path
            }
        }
    }

    static func table(of rows: [MonitorRow], columns: [Column], raw: Bool) -> PrintableTable {
        PrintableTable(title: "eNGF Network Monitor, \(Date().formatted(date: .abbreviated, time: .shortened))",
                       headers: columns.map(\.title), rows: rows.map { row in columns.map { $0.value(row, raw: raw) } })
    }

    static func save(_ rows: [MonitorRow], locations: Bool) -> ModelError? {
        let panel = NSSavePanel()
        panel.title = "Export Connections"
        panel.prompt = "Export"
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.canCreateDirectories = true
        panel.isExtensionHidden = false
        panel.nameFieldStringValue = "eNGF-connections.csv"
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        let columns = Column.allCases.filter { locations || $0 != .location }
        do {
            try Data(table(of: rows, columns: columns, raw: true).csv.utf8).write(to: url, options: .atomic)
            return nil
        } catch {
            return ModelError(title: "Couldn’t export connections", message: error.localizedDescription)
        }
    }
}
