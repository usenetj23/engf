import SwiftUI
import AppKit
import ENGFCore

struct AlertsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var section = Section.findings
    @State private var severityFilter: SeverityFilter?
    @State private var reviewFilter = ReviewFilter.all
    @State private var selection: String?
    @State private var benchmarkSelection: String?
    @State private var showInspector = true

    var body: some View {
        content
            .navigationTitle("Alerts")
            .navigationSubtitle(fatigueSubtitle)
            .toolbar { toolbar }
            .columnInspector(isPresented: $showInspector, width: .wide) { inspector }
            .onAppear(perform: openAuditIfRequested)
            .onChange(of: model.auditRequested) { openAuditIfRequested() }
            .onChange(of: model.benchmarkRequested) { openAuditIfRequested() }
    }

    private func openAuditIfRequested() {
        if model.benchmarkRequested {
            model.benchmarkRequested = false
            section = .benchmark
        }
        guard model.auditRequested else { return }
        model.auditRequested = false
        section = .audit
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

    private var content: some View {
        VStack(spacing: 0) {
            HStack {
                PillSegmented(selection: $section, options: Section.allCases.map { ($0, $0.title) }, accessibilityLabel: "Section")
                Spacer()
                if section == .findings { severityPicker }
            }
            .padding(.horizontal, Theme.Spacing.screen)
            .padding(.vertical, Theme.Spacing.s)
            switch section {
            case .findings: findings
            case .audit: card { if let audit = model.securityAudit { SecurityAuditCard(audit: audit) } }
            case .benchmark: MacBenchmarkSection(selection: $benchmarkSelection) { showInspector = true }
            case .rules: card { CustomRulesCard() }
            }
        }
    }

    private func card(@ViewBuilder _ content: () -> some View) -> some View {
        ScrollView { content().padding(Theme.Spacing.screen) }
    }

    private var findings: some View {
        let shown = alerts
        return TimelineView(.periodic(from: .now, by: 60)) { context in
            AlertsTable(alerts: shown, now: context.date, selection: $selection) { showInspector = true }
        }
        .overlay {
            if shown.isEmpty {
                ContentUnavailableView(model.securityAlerts.isEmpty ? "Nothing suspicious in the last 24 hours" : "No alerts match this filter or search",
                                       systemImage: "checkmark.shield")
            }
        }
        .onChange(of: shown.first?.id, initial: true) { _, first in if selection == nil { selection = first } }
    }

    @ViewBuilder private var inspector: some View {
        if section == .findings, let selection, let alert = model.securityAlerts.first(where: { $0.id == selection }) {
            AlertInspector(alert: alert).id(alert.id)
        } else if section == .benchmark, let report = model.macBenchmark, let benchmarkSelection,
                  let check = report.checks.first(where: { $0.id == benchmarkSelection }) {
            MacBenchmarkInspector(report: report, check: check).id(check.id)
        } else if section == .benchmark {
            ContentUnavailableView("No Recommendation Selected", systemImage: "sidebar.trailing")
        } else {
            ContentUnavailableView("No Finding Selected", systemImage: "sidebar.trailing")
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

    private func export(as format: AlertExportFormat) {
        let panel = NSSavePanel()
        panel.title = "Export Alerts"
        panel.nameFieldStringValue = "eNGF Alerts.\(format.fileExtension)"
        panel.canCreateDirectories = true
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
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
        ToolbarItem {
            Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                .help("Show or hide the selected finding")
        }
    }

    enum Section: String, CaseIterable {
        case findings, audit, benchmark, rules
        var title: String {
            switch self {
            case .findings: "Findings"
            case .audit: "Security Audit"
            case .benchmark: "Mac Benchmark"
            case .rules: "Custom Rules"
            }
        }
    }

    enum SeverityFilter: String, CaseIterable, Identifiable {
        case all, critical, warning, info
        var id: String { rawValue }
        var label: String { switch self { case .all: "All"; case .critical: "Critical"; case .warning: "Warnings"; case .info: "Info" } }
        var severity: AlertSeverity { switch self { case .all, .critical: .critical; case .warning: .warning; case .info: .info } }
    }
}

#Preview("Alerts") { AlertsScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
