import SwiftUI
import AppKit
import ENGFCore

struct AlertsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var severityFilter: SeverityFilter?
    @State private var reviewFilter = ReviewFilter.all

    var body: some View {
        content
            .navigationTitle("Alerts")
            .navigationSubtitle(fatigueSubtitle)
            .toolbar { toolbar }
    }

    private var alerts: [SecurityAlert] {
        let needle = model.searchText
        return model.securityAlerts.filter { alert in
            (severityFilter.map { alert.severity == $0.severity } ?? true)
                && reviewFilter.includes(model.reviewState(of: alert)) && alert.matches(needle)
        }
    }

    private var fatigueSubtitle: String {
        let fatigue = model.alertFatigue
        guard fatigue.total > 0 else { return "Findings from the last 24 hours" }
        var text = "Findings from the last 24 hours, median \(Int(fatigue.medianPerHour.rounded()))/h, p90 \(Int(fatigue.p90PerHour.rounded()))/h"
        if let loudest = fatigue.fatiguedKinds.first { text += ", loudest: \(loudest.title)" }
        return text
    }

    @ViewBuilder private var content: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.l) {
                if let audit = model.securityAudit {
                    SecurityAuditCard(audit: audit)
                }
                feed
                CustomRulesCard()
            }
            .padding(Theme.Spacing.screen)
        }
    }

    private var feed: some View {
        SectionCard("Findings", accessory: { severityPicker }) {
            feedBody
        }
    }

    private var severityPicker: some View {
        PillSegmented(selection: severityBinding, options: severityOptions, accessibilityLabel: "Severity filter")
    }

    private var severityBinding: Binding<SeverityFilter> {
        Binding<SeverityFilter>(get: { severityFilter ?? .all }, set: { newValue in
            severityFilter = newValue == .all ? nil : newValue
        })
    }

    private var severityOptions: [(SeverityFilter, String)] {
        SeverityFilter.allCases.map { ($0, $0.label) }
    }

    @ViewBuilder private var feedBody: some View {
        if alerts.isEmpty {
            Label(model.securityAlerts.isEmpty ? "Nothing suspicious in the last 24 hours" : "No alerts match this filter or search",
                  systemImage: "checkmark.shield")
                .foregroundStyle(.secondary)
                .padding(.vertical, Theme.Spacing.s)
        } else {
            let list = alerts
            LazyVStack(spacing: 0) {
                ForEach(list) { alert in
                    SecurityAlertRow(alert: alert)
                    if alert.id != list.last?.id { Divider() }
                }
            }
        }
    }

    private func export(as format: AlertExportFormat) {
        let panel = NSSavePanel()
        panel.title = "Export Alerts"
        panel.nameFieldStringValue = "eNGF Alerts.\(format.fileExtension)"
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try AlertExport.data(alerts, as: format, state: model.reviewLabel(of:)).write(to: url, options: .atomic)
        } catch {
            model.lastError = ModelError(title: "Couldn’t export the alerts", message: error.localizedDescription)
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItem {
            Picker("State", selection: $reviewFilter) {
                ForEach(ReviewFilter.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.menu)
            .help("Show only open, reviewed or resolved findings")
        }
        ToolbarItem {
            Menu {
                ForEach(AlertExportFormat.allCases, id: \.self) { format in Button(format.title) { export(as: format) } }
            } label: { Label("Export", systemImage: "square.and.arrow.up") }
                .disabled(alerts.isEmpty)
                .help("Save the findings shown here")
        }
        ToolbarItem {
            Button { model.refreshSecurityIntelligence() } label: { Label("Refresh", systemImage: "arrow.clockwise") }
                .help("Run the detectors again now")
        }
        ToolbarItem {
            Button { model.clearAlerts() } label: { Label("Clear", systemImage: "checkmark.circle") }
                .disabled(model.securityAlerts.isEmpty)
                .help("Empty the feed; new findings still arrive")
        }
        ToolbarItem {
            Button { model.restoreAllIgnoredSecurityAlerts() } label: { Label("Restore Ignored", systemImage: "bell.and.waves.left.and.right") }
                .disabled(model.settings.alertsIgnoredKinds.isEmpty && model.settings.alertsIgnoredHosts.isEmpty)
                .help("Stop ignoring the alert types and hosts you dismissed")
        }
    }

    enum SeverityFilter: String, CaseIterable, Identifiable {
        case all, critical, warning, info
        var id: String { rawValue }
        var label: String { switch self { case .all: "All"; case .critical: "Critical"; case .warning: "Warnings"; case .info: "Info" } }
        var severity: AlertSeverity { switch self { case .all, .critical: .critical; case .warning: .warning; case .info: .info } }
    }
}


private struct SecurityAlertRow: View {
    @Environment(AppModel.self) private var model
    let alert: SecurityAlert
    @State private var details: Bool
    @State private var confirmRollBack = false

    init(alert: SecurityAlert) {
        self.alert = alert
        _details = State(initialValue: alert.severity == .critical)
    }

    private var symbol: String {
        switch alert.severity {
        case .critical: "exclamationmark.octagon.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .info: "info.circle.fill"
        }
    }
    private var color: Color {
        switch alert.severity {
        case .critical: Theme.denied
        case .warning: Theme.attention
        case .info: .secondary
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                Image(systemName: symbol).foregroundStyle(color)
                Text(alert.message).font(.callout).fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: Theme.Spacing.m)
                TagLabel(alert.kind.title, tone: alert.severity == .critical ? .danger : alert.severity == .warning ? .warning : .info)
                TimelineView(.periodic(from: .now, by: 60)) { context in
                    Text(Formatting.relativeTime(from: alert.occurredAt, to: context.date))
                        .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                }
            }
            HStack(spacing: Theme.Spacing.s) {
                Button { withAnimation(.easeOut(duration: 0.15)) { details.toggle() } } label: {
                    Label(details ? "Less" : "Details",
                          systemImage: details ? "chevron.up" : "chevron.down")
                }
                .buttonStyle(.plain)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
                if !alert.appNames.isEmpty {
                    Text(alert.appNames.prefix(4).joined(separator: ", "))
                        .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer()
                if model.aiConfigured {
                    Button("Ask AI") { model.askAIAbout(alert: alert, id: alert.id) }
                        .controlSize(.small)
                }
                if alert.kind.entityIsHost {
                    Button(IPAddress(alert.entity) == nil ? "Block Host" : "Block IP", systemImage: "minus.circle") { model.blockSecurityAlert(alert) }
                        .controlSize(.small)
                        .tint(Theme.denied)
                        .disabled(model.alertBlock(alert)?.lifetime == .forever)
                        .help("Deny this destination for every program, with no end date")
                }
                if alert.kind.entityIsHost {
                    Button(model.settings.detonationAnalyzerPath.isEmpty ? "Capture" : "Analyze") { Task { await model.handOff(alert) } }
                        .controlSize(.small)
                        .disabled(model.handoffs[alert.id]?.isRunning == true)
                }
                ReviewStatePicker(finding: alert).labelsHidden().controlSize(.small)
                if alert.kind == .changedWhileClosed {
                    closedChangeActions
                } else {
                    Button("Show") { model.showSecurityAlertInMonitor(alert) }.controlSize(.small)
                }
                Menu {
                    Button("Ignore this host") { model.ignoreSecurityAlert(alert) }
                        .disabled(alert.entity.hasPrefix("app:") || alert.kind == .killchain)
                    Button("Ignore “\(alert.kind.title)” everywhere") { model.ignoreSecurityAlert(alert, byKind: true) }
                    Divider()
                    let marks = model.alertFeedback.count(kind: alert.kind, entity: alert.entity)
                    if marks < AlertFeedbackLedger.suppressAfter {
                        Button(marks == 0 ? "This is normal for me"
                                          : "This is normal for me (\(marks) of \(AlertFeedbackLedger.suppressAfter))") {
                            model.markSecurityAlertSafe(alert)
                        }
                    }
                    if marks > 0 {
                        Button("Remove false-positive mark (\(marks))") { model.unmarkSecurityAlert(kind: alert.kind.rawValue, entity: alert.entity) }
                    }
                } label: {
                    Image(systemName: "bell.slash").controlSize(.small)
                }
                .menuStyle(.borderlessButton)
                .frame(width: 34)
                .help("Ignore this alert type or host")
            }
            if details {
                Text(alert.kind.builtInExplanation)
                    .font(.callout).foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(Theme.Spacing.s)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
                AttackTechniqueLinks(kind: alert.kind)
            }
            suggestion
            explanation
            handoff
        }
        .padding(.vertical, Theme.Spacing.s)
        .contentShape(Rectangle())
        .contextMenu { ReviewStateMenu { model.setReviewState($0, for: [alert]) } }
    }

    @ViewBuilder private var closedChangeActions: some View {
        Button("Acknowledge") { Task { await model.acknowledgeClosedChange() } }
            .controlSize(.small)
            .help("Keep the setup as it is now and compare with it from now on")
        if model.closedChangeVersionID != nil {
            Button("Roll Back…") { confirmRollBack = true }
                .controlSize(.small)
                .help("Put back the rules, settings and lists eNGF saved when it last quit, then restart eNGF")
                .confirmationDialog("Roll back to the setup saved at quit?", isPresented: $confirmRollBack, titleVisibility: .visible) {
                    Button("Roll Back and Restart eNGF", role: .destructive) { rollBack() }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("Your rules, profiles, blocklists, settings and protection switches are replaced by those eNGF saved when it last quit. A snapshot of what you have now is saved first.")
                }
        }
    }

    private func rollBack() {
        Task {
            do {
                try await model.rollBackClosedChange()
                guard model.persistenceClosed else { return }
                try Relaunch.now()
            } catch {
                model.lastError = model.persistenceClosed
                    ? ModelError(title: "It is rolled back", message: "Quit eNGF and open it again.")
                    : ModelError(title: "Couldn’t roll back", message: "Nothing was changed. \(error.localizedDescription)")
            }
        }
    }

    @ViewBuilder private var suggestion: some View {
        let aiRec = model.aiRecommendation(for: alert.id)
        let rec = aiRec ?? alert.kind.suggestedAction
        if rec == .block || rec == .allow || (rec == .monitor && alert.kind == .flowDrift) {
            let tint: Color = rec == .block ? Theme.denied : rec == .allow ? Theme.allowed : Theme.accent
            HStack(spacing: Theme.Spacing.s) {
                Image(systemName: aiRec == nil ? "lightbulb" : "sparkles")
                    .foregroundStyle(tint)
                Text("Suggested: \(rec.label)")
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(tint.opacity(0.15), in: Capsule())
                    .foregroundStyle(tint)
                Spacer()
                if rec == .block, alert.kind.entityIsHost, !alert.entity.hasPrefix("app:") {
                    if let block = model.alertBlock(alert) {
                        Label(blockState(block), systemImage: "checkmark.circle.fill")
                            .font(.caption.weight(.semibold)).foregroundStyle(Theme.denied)
                        Button("Show Rule") { model.showRule(block.id) }
                            .controlSize(.small)
                            .help("Open the rule that blocks this destination")
                    } else {
                        Button("Block 24 h", systemImage: "clock.badge.xmark") {
                            model.blockSecurityAlertTemporarily(alert)
                        }
                        .controlSize(.small)
                        .help("Adds a temporary deny rule that expires after 24 hours")
                    }
                } else if rec == .monitor, alert.kind == .flowDrift,
                          let process = alert.entity.split(separator: ":", omittingEmptySubsequences: false).last.map(String.init) {
                    Button("Re-baseline", systemImage: "arrow.clockwise.circle") {
                        model.rebaselineFlowDNA(process)
                    }
                    .controlSize(.small)
                    .help("Accept this behaviour as the process's new baseline")
                }
            }
            .padding(.vertical, 2)
        }
    }

    private func blockState(_ rule: Rule) -> String {
        guard case .until(let end) = rule.lifetime else { return "Blocked" }
        return "Blocked until \(end.formatted(date: .omitted, time: .shortened))"
    }

    @ViewBuilder private var handoff: some View {
        if let handoff = model.handoffs[alert.id] {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: Theme.Spacing.s) {
                    Text(handoff.isRunning ? "Analyzing…" : handoff.report.map { "Analyzer exit code \($0.exitCode.map(String.init) ?? "none")" } ?? "Capture saved")
                        .font(.caption.weight(.semibold))
                    Button("Show in Finder") { NSWorkspace.shared.activateFileViewerSelecting([handoff.capture]) }.controlSize(.small)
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
                Text("Asking the model…").font(.caption).foregroundStyle(.secondary)
            }
        } else if let text = model.aiExplanation(for: alert.id) {
            Text(text).font(.callout).foregroundStyle(.primary)
                .padding(Theme.Spacing.s)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 6))
        }
    }
}

#Preview("Alerts") { AlertsScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
