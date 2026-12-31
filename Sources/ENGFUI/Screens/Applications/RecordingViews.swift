import AppKit
import SwiftUI
import ENGFCore

struct RecordingMenu: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    var body: some View {
        if model.recording?.app.id == app.id {
            Button(tr("Stop Recording and Save…"), systemImage: "stop.circle") { model.stopRecording() }
        } else {
            Menu(tr("Record Connections"), systemImage: "record.circle") {
                ForEach(AppRecording.durations, id: \.self) { seconds in
                    Button(RecordingExport.title(seconds)) { model.startRecording(app, duration: seconds) }
                }
            }
            .disabled(!model.canRecord(app))
        }
    }
}

struct RecordingCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    var body: some View {
        SectionCard(tr("Recording"), symbol: "record.circle") {
            if let recording = model.recording, recording.app.id == app.id {
                VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                    HStack(spacing: Theme.Spacing.s) {
                        LiveDot(size: 7)
                        TimelineView(.periodic(from: .now, by: 1)) { context in
                            Text(tr("Recording, \(RecordingExport.clock(recording.remaining(at: context.date))) left")).tabularNumbers()
                        }
                    }
                    ControlGroup {
                        Button(tr("Stop and Save…")) { model.stopRecording() }
                        Button(tr("Discard")) { model.cancelRecording() }
                    }
                }
            } else {
                Menu(tr("Record Connections"), systemImage: "record.circle") {
                    ForEach(AppRecording.durations, id: \.self) { seconds in
                        Button(RecordingExport.title(seconds)) { model.startRecording(app, duration: seconds) }
                    }
                }
                .disabled(!model.canRecord(app))
            }
        }
    }
}

enum RecordingExport {
    static func title(_ seconds: TimeInterval) -> String {
        seconds >= 3_600 ? tr("\(Int(seconds / 3_600)) Hours") : tr("\(Int(seconds / 60)) Minutes")
    }

    static func clock(_ seconds: TimeInterval) -> String {
        let whole = Int(seconds.rounded(.up))
        return String(format: "%d:%02d", whole / 60, whole % 60)
    }

    static func urls(for chosen: URL) -> (markdown: URL, json: URL) {
        let known: Set<String> = ["md", "json"]
        let base = known.contains(chosen.pathExtension.lowercased()) ? chosen.deletingPathExtension() : chosen
        return (base.appendingPathExtension("md"), base.appendingPathExtension("json"))
    }

    @MainActor
    static func save(_ report: AppRecordingReport) -> ModelError? {
        let panel = NSSavePanel()
        panel.title = tr("Save Recording of \(report.appName)")
        panel.message = tr("A Markdown and a JSON report are saved with this name.")
        panel.prompt = tr("Save")
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = report.suggestedName
        guard panel.runVisibly() == .OK, let url = panel.url else { return nil }
        let files = urls(for: url)
        let existing = [files.markdown, files.json].filter { $0 != url && FileManager.default.fileExists(atPath: $0.path) }
        if !existing.isEmpty {
            let alert = NSAlert()
            alert.messageText = existing.count == 2 ? tr("Replace \(existing[0].lastPathComponent) and \(existing[1].lastPathComponent)?")
                : tr("Replace \(existing[0].lastPathComponent)?")
            alert.addButton(withTitle: tr("Replace"))
            alert.addButton(withTitle: tr("Cancel"))
            guard alert.runVisibly() == .alertFirstButtonReturn else { return nil }
        }
        do {
            try Data(report.markdown().utf8).write(to: files.markdown, options: .atomic)
            try report.json().write(to: files.json, options: .atomic)
            return nil
        } catch {
            return ModelError(title: tr("Couldn’t save the recording"), message: error.localizedDescription)
        }
    }
}
