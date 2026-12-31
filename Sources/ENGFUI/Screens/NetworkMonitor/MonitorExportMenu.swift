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
        Menu(tr("Export"), systemImage: "square.and.arrow.up") {
            Button(tr("Export CSV…"), systemImage: "tablecells") {
                if let error = MonitorExport.save(rows, features: model.features) { model.lastError = error }
            }
            Button(tr("Print…"), systemImage: "printer") {
                let columns = MonitorExport.Column.shown(MonitorTable.layout(from: storedColumns), features: model.features)
                PrintableTable.print([MonitorExport.table(of: rows, columns: columns, raw: false)])
            }
        }
        .disabled(vm.groups.isEmpty)
        .help(tr("Export or print the connections shown"))
    }
}

extension MonitorExport {
    static func save(_ rows: [MonitorRow], features: FeatureAvailability) -> ModelError? {
        let panel = NSSavePanel()
        panel.title = tr("Export Connections")
        panel.prompt = tr("Export")
        panel.nameFieldStringValue = "eNGF-connections.csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        (panel.canCreateDirectories, panel.isExtensionHidden) = (true, false)
        guard panel.runVisibly() == .OK, let url = panel.url else { return nil }
        let columns = Column.allCases.filter { $0.isAvailable(features) }
        do {
            let csv = Localization.inEnglish { table(of: rows, columns: columns, raw: true).csv }
            try Data(csv.utf8).write(to: url, options: .atomic)
            return nil
        } catch {
            return ModelError(title: tr("Couldn’t export connections"), message: error.localizedDescription)
        }
    }
}
