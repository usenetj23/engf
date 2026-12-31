import SwiftUI
import AppKit
import ENGFCore

extension AlertSeverity {
    var symbol: String {
        switch self {
        case .critical: "exclamationmark.octagon.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .info: "info.circle.fill"
        }
    }
    var color: Color {
        switch self {
        case .critical: Theme.denied
        case .warning: Theme.attention
        case .info: .secondary
        }
    }
}

struct AlertInspector: View {
    @Environment(AppModel.self) private var model
    let alert: SecurityAlert
    @State private var confirmRollBack = false
    @State private var pendingAllowance: LaunchAllowance?

    var body: some View {
        Form {
            Section(alert.kind.title) {
                Label { Text(shown(alert.message)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) } icon: {
                    Image(systemName: alert.severity.symbol).foregroundStyle(alert.severity.color)
                }
                if !alert.appNames.isEmpty { LabeledContent(tr("Application"), value: alert.appNames.joined(separator: ", ")) }
                LabeledContent(tr("Last Seen")) { Text(alert.occurredAt, format: .dateTime.day().month().hour().minute()) }
                LabeledContent(tr("State")) { ReviewStatePicker(finding: alert).labelsHidden().fixedSize() }
                suggestion
            }
            Section(tr("Actions")) { actions }
            if model.aiBusy(for: alert.id) || model.aiExplanation(for: alert.id) != nil { Section(tr("AI")) { explanation } }
            if model.handoffs[alert.id] != nil { Section(tr("Capture")) { handoff } }
            Section(tr("About This Finding")) {
                Text(alert.kind.builtInExplanation).fixedSize(horizontal: false, vertical: true)
                AttackTechniqueLinks(kind: alert.kind)
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder private var actions: some View {
        if alert.kind == .changedWhileClosed {
            closedChangeActions
        } else {
            Button(tr("Show in Network Monitor"), systemImage: "waveform.path.ecg") { model.showSecurityAlertInMonitor(alert) }
        }
        if alert.kind.entityIsHost, let host = alert.blockableHost {
            Button(IPAddress(host) == nil ? tr("Block Host") : tr("Block IP"), systemImage: "minus.circle") { model.blockSecurityAlert(alert) }
                .disabled(model.alertBlock(alert)?.lifetime == .forever)
                .help(tr("Deny this destination for every program, with no end date"))
            Button(model.settings.detonationAnalyzerPath.isEmpty ? tr("Capture##action") : tr("Analyze"), systemImage: "record.circle") { Task { await model.handOff(alert) } }
                .disabled(model.handoffs[alert.id]?.isRunning == true)
        }
        if let question = model.askedLaunch(of: alert) {
            Button(tr("Allow to Open"), systemImage: "checkmark.circle") { Task { await prepareAllowance(question) } }
                .confirmationDialog(pendingAllowance.map { tr("Allow \($0.name) to open?") } ?? tr("Allow it to open?"), isPresented: Binding(get: { pendingAllowance != nil }, set: { if !$0 { pendingAllowance = nil } }),
                                    titleVisibility: .visible, presenting: pendingAllowance) { allowance in
                    Button(tr("Allow to Open")) { allowLaunch(allowance) }
                    Button(tr("Cancel"), role: .cancel) {}
                } message: { allowance in
                    Text(allowance.kind == .program
                         ? tr("This program (code hash \(Self.short(allowance))) opens from now on wherever it is, as long as it is this very build. macOS asks for an administrator password.")
                         : allowance.kind == .file
                         ? tr("This script (SHA-256 \(Self.short(allowance))) opens from now on while it stays where it is, unchanged. macOS asks for an administrator password.")
                         : tr("This script (file \(Self.short(allowance))) opens from now on while it stays where it is, unchanged. macOS asks for an administrator password."))
                }
            Button(tr("Keep Stopped"), systemImage: "xmark.circle") { model.setReviewState(.resolved, for: [alert]) }
        }
        if let paused = model.pausedProgram(of: alert) {
            PausedProgramActions(program: paused)
            if case .policyRejected = model.endpointState(of: \.encryption) {
                Button(tr("Apply Changes")) { model.sendCaptureAccessCommand(.apply) }
                    .help(tr("Ask for the administrator password again, so that the programs you allowed count"))
            }
        }
        if let program = model.blockableProgram(of: alert) {
            Button(tr("Block Program"), systemImage: "minus.circle") { model.blockProgram(program) }
                .disabled(model.isProgramBlocked(program))
                .help(tr("Deny every connection of this program, with no end date"))
        }
        if model.aiConfigured { Button(tr("Ask AI"), systemImage: "sparkles") { model.askAIAbout(alert: alert, id: alert.id) } }
        Menu(tr("Ignore"), systemImage: "bell.slash") { AlertIgnoreItems(alert: alert) }
            .fixedSize()
            .help(tr("Ignore this alert type or host"))
    }

    @ViewBuilder private var closedChangeActions: some View {
        Button(tr("Acknowledge")) { Task { await model.acknowledgeClosedChange() } }
            .controlSize(.small)
            .help(tr("Keep the setup as it is now and compare with it from now on"))
        if model.closedChangeVersionID != nil {
            Button(tr("Roll Back…")) { confirmRollBack = true }
                .controlSize(.small)
                .help(tr("Put back the rules, settings and lists eNGF saved when it last quit, then restart eNGF"))
                .confirmationDialog(tr("Roll back to the setup saved at quit?"), isPresented: $confirmRollBack, titleVisibility: .visible) {
                    Button(tr("Roll Back and Restart eNGF"), role: .destructive) { rollBack() }
                    Button(tr("Cancel"), role: .cancel) {}
                } message: {
                    Text(tr("Your rules, profiles, blocklists, settings and protection switches are replaced by those eNGF saved when it last quit. A snapshot of what you have now is saved first."))
                }
        }
    }

    private static func short(_ allowance: LaunchAllowance) -> String {
        String((allowance.kind == .program ? allowance.value : allowance.sha256 ?? allowance.stamp ?? "").prefix(12))
    }

    private func prepareAllowance(_ question: LaunchQuestion) async {
        switch await AppModel.launchAllowance(for: question) {
        case .success(let allowance): pendingAllowance = allowance
        case .failure(let refusal): model.lastError = ModelError(title: tr("Nothing was allowed"), message: refusal.message)
        }
    }

    private func allowLaunch(_ allowance: LaunchAllowance) {
        if let refusal = model.allowLaunch(allowance) {
            model.lastError = ModelError(title: tr("Nothing was allowed"), message: refusal)
        } else {
            model.setReviewState(.resolved, for: [alert])
        }
    }

    private func rollBack() {
        Task {
            do {
                try await model.rollBackClosedChange()
                guard model.isRestored else { return }
                try Relaunch.now()
            } catch {
                model.lastError = model.isRestored
                    ? ModelError(title: tr("It is rolled back"), message: tr("Quit eNGF and open it again."))
                    : ModelError(title: tr("Couldn’t roll back"), message: tr("Nothing was changed. \(error.localizedDescription)"))
            }
        }
    }

    @ViewBuilder private var suggestion: some View {
        let aiRec = model.aiRecommendation(for: alert.id)
        let rec = aiRec ?? alert.kind.suggestedAction
        if rec == .block || rec == .allow || (rec == .monitor && alert.kind == .flowDrift) {
            let tint: Color = rec == .block ? Theme.denied : rec == .allow ? Theme.allowed : Theme.accent
            let chip = HStack(spacing: Theme.Spacing.s) {
                Image(systemName: aiRec == nil ? "lightbulb" : "sparkles")
                    .foregroundStyle(tint)
                Text(tr("Suggested: \(rec.label)"))
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, Theme.Spacing.s).padding(.vertical, Theme.Spacing.chipY)
                    .background(tint.opacity(0.15), in: Capsule())
                    .foregroundStyle(tint)
            }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: Theme.Spacing.s) { chip; Spacer(); suggestedAction(rec) }
                VStack(alignment: .leading, spacing: Theme.Spacing.s) { chip; suggestedAction(rec) }
            }
            .padding(.vertical, Theme.Spacing.xxs)
        }
    }

    @ViewBuilder private func suggestedAction(_ rec: AIRecommendation) -> some View {
        if rec == .block, alert.kind.entityIsHost, alert.blockableHost != nil {
            if let block = model.alertBlock(alert) {
                Label(blockState(block), systemImage: "checkmark.circle.fill")
                    .font(.caption.weight(.semibold)).foregroundStyle(Theme.denied)
                Button(tr("Show Rule")) { model.showRule(block.id) }
                    .controlSize(.small)
                    .help(tr("Open the rule that blocks this destination"))
            } else {
                Button(tr("Block 24 h"), systemImage: "clock.badge.xmark") {
                    model.blockSecurityAlertTemporarily(alert)
                }
                .controlSize(.small)
                .help(tr("Adds a temporary deny rule that expires after 24 hours"))
            }
        } else if rec == .monitor, alert.kind == .flowDrift,
                  let process = alert.entity.split(separator: ":", omittingEmptySubsequences: false).last.map(String.init) {
            Button(tr("Re-baseline"), systemImage: "arrow.clockwise.circle") {
                model.rebaselineFlowDNA(process)
            }
            .controlSize(.small)
            .help(tr("Accept this behaviour as the process's new baseline"))
        }
    }

    private func blockState(_ rule: Rule) -> String {
        guard case .until(let end) = rule.lifetime else { return tr("Blocked##state") }
        return tr("Blocked until \(end.formatted(Calendar.current.isDateInToday(end) ? .dateTime.hour().minute() : .dateTime.day().month().hour().minute()))")
    }

    @ViewBuilder private var handoff: some View {
        if let handoff = model.handoffs[alert.id] {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                HStack(spacing: Theme.Spacing.s) {
                    Text(handoff.isRunning ? tr("Analyzing…") : handoff.report.map { $0.exitCode.map { tr("Analyzer exit code \(String($0))") } ?? tr("Analyzer exit code none") } ?? tr("Capture saved"))
                        .font(.caption.weight(.semibold))
                    if FileManager.default.fileExists(atPath: handoff.capture.path) {
                        Button(tr("Show in Finder")) { NSWorkspace.shared.activateFileViewerSelecting([handoff.capture]) }.controlSize(.small)
                    }
                }
                if let output = handoff.report?.output, !output.isEmpty {
                    Text(output).font(.caption.monospaced()).textSelection(.enabled).lineLimit(8)
                }
            }
        }
    }

    @ViewBuilder private var explanation: some View {
        if model.aiBusy(for: alert.id) {
            HStack(spacing: Theme.Spacing.s) {
                ProgressView().controlSize(.small)
                Text(tr("Asking the model…")).font(.caption).foregroundStyle(.secondary)
            }
        } else if let text = model.aiExplanation(for: alert.id) {
            Text(text).font(.callout).foregroundStyle(.primary)
                .padding(Theme.Spacing.s)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
        }
    }
}

struct AlertIgnoreItems: View {
    @Environment(AppModel.self) private var model
    let alert: SecurityAlert

    var body: some View {
        Button(tr("Ignore this host")) { model.ignoreSecurityAlert(alert) }
            .disabled(alert.entity.hasPrefix("app:") || alert.kind == .killchain)
        Button(tr("Ignore “\(alert.kind.title)” everywhere")) { model.ignoreSecurityAlert(alert, byKind: true) }
        Divider()
        let marks = model.alertFeedback.count(kind: alert.kind, entity: alert.entity)
        if marks < AlertFeedbackLedger.suppressAfter {
            Button(marks == 0 ? tr("This is normal for me") : tr("This is normal for me (\(marks) of \(AlertFeedbackLedger.suppressAfter))")) { model.markSecurityAlertSafe(alert) }
        }
        if marks > 0 {
            Button(tr("Remove false-positive mark (\(marks))")) { model.unmarkSecurityAlert(kind: alert.kind.rawValue, entity: alert.entity) }
        }
    }
}
