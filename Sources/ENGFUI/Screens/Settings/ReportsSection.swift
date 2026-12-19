import SwiftUI
import AppKit
import ENGFCore

struct ReportsSection: View {
    @Environment(AppModel.self) private var model
    @State private var failure: String?

    private var folder: URL? { AppModel.resolveReportFolder(model.settings.reportFolderBookmark) }

    var body: some View {
        Section("Reports") {
            Picker("Write a PDF report", selection: model.setting(\.reportSchedule)) {
                ForEach(ReportSchedule.allCases) { Text($0.title).tag($0) }
            }
            .infoHelp("Write a PDF summary to the folder below on a schedule.", more: "A PDF summary of the last day (Daily) or the last 7 days (Weekly) is written to the folder below while eNGF is running. It holds totals, top apps, servers and countries, blocks by rule, findings and the changes against the period before. Nothing is sent anywhere. Off by default.")
            if model.features.reports || model.settings.reportFolderBookmark != nil {
                LabeledContent("Report folder") {
                    HStack {
                        if let folder { Text(folder.lastPathComponent).foregroundStyle(.secondary).lineLimit(1) }
                        Button("Choose…") { choose() }
                            .help("Choose the folder where scheduled reports are saved")
                    }
                }
                .help("The folder where scheduled reports are saved. eNGF keeps access to it until you choose another.")
            }
            if let last = model.settings.reportLastRun {
                LabeledContent("Last report", value: last.formatted(date: .abbreviated, time: .shortened))
            }
            if let failure { Text(failure).foregroundStyle(Theme.problem) }
        }
        .settingsAnchor("Reports")
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.title = "Report Folder"
        panel.prompt = "Choose"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        do {
            let bookmark = try AppModel.reportFolderBookmark(for: url)
            failure = nil
            model.updateSettingsFromWindow { $0.reportFolderBookmark = bookmark }
        } catch {
            failure = "Couldn’t use that folder: \(error.localizedDescription)"
        }
    }
}
