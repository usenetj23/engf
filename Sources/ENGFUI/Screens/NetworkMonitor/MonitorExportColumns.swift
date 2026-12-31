import SwiftUI
import ENGFCore

enum MonitorExport {
    enum Column: String, CaseIterable {
        case server = "name", rule, location, port, sent, received, last, download = "rate", upload, ruleID, application, address, `protocol`, applicationProtocol, direction,
             localPort, interface, state, connections, total, firstSeen, decidedBy, owner, reputation, pid, user, bundleID,
             signature, path

        var title: String {
            switch self {
            case .server: tr("Server")
            case .download: tr("Download Rate")
            case .upload: tr("Upload Rate")
            case .ruleID: tr("Rule ID")
            case .localPort: tr("Local Port")
            case .firstSeen: tr("First Seen")
            case .decidedBy: tr("Decided By")
            case .owner: tr("Network")
            case .pid: "PID"
            case .rule: tr("Rule")
            case .location: tr("Location")
            case .port: tr("Port")
            case .sent: tr("Sent")
            case .received: tr("Received")
            case .last: tr("Last")
            case .application: tr("Application")
            case .address: tr("Address")
            case .protocol: tr("Protocol")
            case .direction: tr("Direction")
            case .interface: tr("Interface")
            case .state: tr("State")
            case .connections: tr("Connections")
            case .total: tr("Total")
            case .reputation: tr("Reputation")
            case .user: tr("User")
            case .signature: tr("Signature")
            case .path: tr("Path")
            case .bundleID: tr("Bundle ID")
            case .applicationProtocol: tr("Application Protocol")
            }
        }

        var isShownByDefault: Bool { [.server, .rule, .location, .port, .sent, .received, .last, .download, .upload].contains(self) }

        func isAvailable(_ features: FeatureAvailability) -> Bool {
            switch self {
            case .location: features.locations
            case .owner: features.owner
            case .reputation: features.reputation
            case .applicationProtocol: features.inspection
            default: true
            }
        }

        static func shown(_ layout: ColumnLayout, features: FeatureAvailability) -> [Column] {
            allCases.filter { column in
                if !column.isAvailable(features) { return false }
                if column == .server { return true }
                return layout.shown[column == .upload ? Column.download.rawValue : column.rawValue] ?? column.isShownByDefault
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
            case .rule: return row.connection.map { $0.isDenied ? tr("Denied") : tr("Allowed") } ?? ""
            case .location: return raw ? MonitorRowFactory.location(of: row) : row.location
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
        PrintableTable(title: tr("eNGF Network Monitor, \(Date().formatted(date: .abbreviated, time: .shortened))"),
                       headers: columns.map(\.title), rows: rows.map { row in columns.map { $0.value(row, raw: raw) } })
    }
}
