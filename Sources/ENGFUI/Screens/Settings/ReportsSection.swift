import SwiftUI
import AppKit
import ENGFCore

struct ReportsSection: View {
    @Environment(AppModel.self) private var model
    @State private var failure: String?

    private var folder: URL? { AppModel.resolveReportFolder(model.settings.reportFolderBookmark) }

    var body: some View {
        Section(tr("Reports")) {
            Picker(tr("Write a PDF report"), selection: model.setting(\.reportSchedule)) {
                ForEach(ReportSchedule.allCases) { Text($0.title).tag($0) }
            }
            .infoHelp(tr("Write a PDF summary to the folder below on a schedule."), more: tr("A PDF summary of the last day (Daily) or the last 7 days (Weekly) is written to the folder below while eNGF is running. It holds totals, top apps, servers and countries, blocks by rule, findings and the changes against the period before. Nothing is sent anywhere. Off by default."))
            if model.features.reports || model.settings.reportFolderBookmark != nil {
                LabeledContent(tr("Report folder")) {
                    HStack {
                        if let folder { Text(folder.lastPathComponent).foregroundStyle(.secondary).lineLimit(1) }
                        Button(tr("Choose…")) { choose() }
                            .help(tr("Choose the folder where scheduled reports are saved"))
                    }
                }
                .help(tr("The folder where scheduled reports are saved. eNGF keeps access to it until you choose another."))
            }
            if let last = model.settings.reportLastRun {
                LabeledContent(tr("Last report"), value: last.formatted(date: .abbreviated, time: .shortened))
            }
            if let failure { Text(failure).foregroundStyle(Theme.problem) }
        }
        .settingsAnchor("Reports")
    }

    private func choose() {
        let panel = NSOpenPanel()
        panel.title = tr("Report Folder")
        panel.prompt = tr("Choose")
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
            failure = tr("Couldn’t use that folder: \(error.localizedDescription)")
        }
    }
}
