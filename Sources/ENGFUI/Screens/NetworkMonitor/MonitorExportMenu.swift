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
        Menu("Export", systemImage: "square.and.arrow.up") {
            Button("Export CSV…", systemImage: "tablecells") {
                if let error = MonitorExport.save(rows, features: model.features) { model.lastError = error }
            }
            Button("Print…", systemImage: "printer") {
                let columns = MonitorExport.Column.shown(MonitorTable.layout(from: storedColumns), features: model.features)
                PrintableTable.print([MonitorExport.table(of: rows, columns: columns, raw: false)])
            }
        }
        .disabled(vm.groups.isEmpty)
        .help("Export or print the connections shown")
    }
}

extension MonitorExport {
    static func save(_ rows: [MonitorRow], features: FeatureAvailability) -> ModelError? {
        let panel = NSSavePanel()
        panel.title = "Export Connections"
        panel.prompt = "Export"
        panel.nameFieldStringValue = "eNGF-connections.csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        (panel.canCreateDirectories, panel.isExtensionHidden) = (true, false)
        guard panel.runVisibly() == .OK, let url = panel.url else { return nil }
        let columns = Column.allCases.filter { $0.isAvailable(features) }
        do {
            try Data(table(of: rows, columns: columns, raw: true).csv.utf8).write(to: url, options: .atomic)
            return nil
        } catch {
            return ModelError(title: "Couldn’t export connections", message: error.localizedDescription)
        }
    }
}
