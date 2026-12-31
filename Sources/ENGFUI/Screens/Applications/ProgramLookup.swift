import SwiftUI
import AppKit
import ENGFCore

struct ProgramLookup: View {
    @Environment(AppModel.self) private var model
    let sha256: String

    var body: some View {
        let features = model.features
        if features.programs { OpenHashCard(sha256: sha256) }
        if features.virusTotal { VirusTotalCard(text: sha256, connection: nil, isProgram: true) }
    }
}

struct AlertProgramLookup: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    @State private var isUnreadable = false

    var body: some View {
        Group {
            if let sha256 = model.alertProgramHashes[alert.id] {
                ProgramLookup(sha256: sha256)
            } else if isUnreadable {
                Text(tr("The program's file cannot be read")).foregroundStyle(.secondary)
            } else {
                ProgressView().controlSize(.small)
            }
        }
        .task(id: alert.id) {
            let sha256 = await Self.hash(alert.app.path)
            if Task.isCancelled { return }
            model.alertProgramHashes[alert.id] = sha256
            isUnreadable = sha256 == nil
        }
    }

    @concurrent static func hash(_ path: String) async -> String? { try? BinaryDetails.inspect(path: path).sha256 }
}

private struct OpenHashCard: View {
    @Environment(AppModel.self) private var model
    let sha256: String

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.openHashBusy.contains(sha256) {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Asking OpenHash…")).font(.caption).foregroundStyle(.secondary)
                }
            } else if let report = model.openHashReports[sha256] {
                reportBody(report)
                Button(tr("Look up again"), action: lookUp).controlSize(.small)
            } else {
                Button(tr("Look Up at OpenHash…"), systemImage: "number", action: lookUp)
            }
            if let problem = model.openHashProblems[sha256] { Text(problem).font(.caption).foregroundStyle(Theme.attention) }
        }
    }

    private func lookUp() { Task { await model.lookUpAtOpenHash(sha256) } }

    @ViewBuilder private func reportBody(_ report: OpenHashReport) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Text(tr("OpenHash")).font(.callout.weight(.semibold))
            TagLabel(report.title, tone: Self.tone(report.verdict))
            Spacer()
            if let page = report.pageURL {
                Button(tr("Open at OpenHash"), systemImage: "safari") { NSWorkspace.shared.open(page) }
                    .labelStyle(.iconOnly)
                    .buttonStyle(.borderless).help(tr("Open the record of this program in your browser"))
            }
        }
        if report.verdict == .noRecord {
            Text(tr("Never analyzed. That does not mean it is safe.")).font(.callout).fixedSize(horizontal: false, vertical: true)
        }
        if let reason = report.reason { Text(reason).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
        ForEach(report.findings, id: \.self) { Text($0).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        if report.isReviewed { Text(tr("Reviewed by a person")).font(.caption).foregroundStyle(.secondary) }
        if let date = report.analyzedAt {
            Text(tr("Analyzed \(date.formatted(date: .abbreviated, time: .omitted))")).font(.caption).foregroundStyle(.secondary)
        }
    }

    static func tone(_ verdict: OpenHashReport.Verdict) -> TagLabel.Tone {
        switch verdict {
        case .benign: .success
        case .dualUse, .suspicious: .warning
        case .hostile: .danger
        case .unclear, .noRecord, .busy, .unavailable: .neutral
        }
    }
}

struct AtomScanCard: View {
    @Environment(AppModel.self) private var model
    let path: String
    let sha256: String

    @concurrent static func isInstalled() async -> Bool { AtomScanner.locate() != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            if model.atomScanTasks[sha256] != nil {
                HStack(spacing: Theme.Spacing.s) {
                    ProgressView().controlSize(.small)
                    Text(tr("Scanning with atomscan…")).font(.caption).foregroundStyle(.secondary)
                    Button(tr("Cancel"), action: scan).controlSize(.small)
                }
            } else if let report = model.atomScanReports[sha256] {
                reportBody(report)
                Button(tr("Scan again"), action: scan).controlSize(.small)
            } else {
                Button(tr("Scan with atomscan"), systemImage: "magnifyingglass", action: scan)
            }
            if let problem = model.atomScanProblems[sha256] {
                Text(problem).font(.caption).foregroundStyle(Theme.attention).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func scan() { model.scanWithAtomscan(path: path, sha256: sha256) }

    @ViewBuilder private func reportBody(_ report: AtomScanReport) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Text(tr("atomscan")).font(.callout.weight(.semibold))
            TagLabel(report.title, tone: Self.tone(report.verdict))
        }
        switch report.verdict {
        case .rulesMissing:
            Text(tr("Some of its rules were missing or could not run, so this proves nothing. Run atomscan rules update in Terminal."))
                .font(.callout).fixedSize(horizontal: false, vertical: true)
        case .unclear:
            Text(tr("No verdict. That does not mean it is safe.")).font(.callout).fixedSize(horizontal: false, vertical: true)
        case .benign, .dualUse, .suspicious, .hostile, .failed: EmptyView()
        }
        if let reason = report.reason { Text(reason).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
        ForEach(report.findings, id: \.self) { Text($0).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
        if report.isReviewed { Text(tr("Reviewed by a person")).font(.caption).foregroundStyle(.secondary) }
        Text(report.rulesAt.map { tr("Rules written \($0.formatted(.relative(presentation: .named)))") } ?? tr("Age of the rules unknown"))
            .font(.caption).foregroundStyle(.secondary)
    }

    static func tone(_ verdict: AtomScanReport.Verdict) -> TagLabel.Tone {
        switch verdict {
        case .benign: .success
        case .dualUse, .suspicious, .rulesMissing: .warning
        case .hostile: .danger
        case .unclear, .failed: .neutral
        }
    }
}
