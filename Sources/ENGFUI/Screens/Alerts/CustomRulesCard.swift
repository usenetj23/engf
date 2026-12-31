import SwiftUI
import AppKit
import ENGFCore
import UniformTypeIdentifiers

struct CustomRulesCard: View {
    @Environment(AppModel.self) private var model
    @State private var editing: CustomAlertRule?
    @State private var isNew = false
    @State private var report: ImportReport?

    struct ImportReport: Identifiable {
        let id = UUID()
        let summary: String
        let details: [String]
        private static let mostShown = 10

        var shownDetails: String {
            (details.prefix(Self.mostShown) + (details.count > Self.mostShown ? [tr("and \(details.count - Self.mostShown) more")] : [])).joined(separator: "\n")
        }
    }

    var body: some View {
        SectionCard(tr("Custom rules"), symbol: "slider.horizontal.3", accessory: { menu }) {
            if model.customRules.rules.isEmpty {
                Text(tr("No custom rules yet. A rule watches the recorded flows for your own conditions (a process, host, port, size) and raises an alert when traffic fits them. Sigma files import their supported subset."))
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.vertical, Theme.Spacing.s)
            } else {
                VStack(spacing: 0) {
                    ForEach(model.customRules.rules) { rule in
                        row(rule)
                        if rule.id != model.customRules.rules.last?.id { Divider() }
                    }
                }
            }
            if !model.customRules.rejected.isEmpty {
                Label(tr("\(model.customRules.rejected.count) saved rules could not be read: \(model.customRules.rejected.prefix(3).map { shown($0) }.joined(separator: "; "))"),
                      systemImage: "exclamationmark.triangle")
                    .font(.caption).foregroundStyle(Theme.attention)
                    .padding(.top, Theme.Spacing.s)
            }
            HStack {
                Button(tr("New rule…"), systemImage: "plus") {
                    isNew = true
                    editing = CustomAlertRule(title: "", clauses: [CustomRuleClause(field: .domainOrSNI, op: .contains, values: [""])])
                }
                .controlSize(.small)
                Spacer()
            }
            .padding(.top, Theme.Spacing.s)
        }
        .sheet(item: $editing) { rule in
            CustomRuleEditorSheet(rule: rule, isNew: isNew)
        }
        .alert(item: $report) { report in
            Alert(title: Text(tr("Import: \(report.summary)")),
                  message: report.details.isEmpty ? nil : Text(report.shownDetails),
                  dismissButton: .default(Text(tr("OK"))))
        }
    }

    private func row(_ rule: CustomAlertRule) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Toggle(rule.title, isOn: Binding<Bool>(get: { rule.isEnabled }, set: { (on: Bool) in model.setCustomRuleEnabled(id: rule.id, on) }))
                .labelsHidden().toggleStyle(.switch).controlSize(.mini)
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                HStack(spacing: Theme.Spacing.xs) {
                    Text(rule.title).font(.callout.weight(.medium))
                    if rule.sigmaID != nil { TagLabel("Sigma", tone: .info) }
                }
                Text(rule.phrase).font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer()
            if let hits = rule.hitCount > 0 ? "×\(rule.hitCount)" : nil {
                Text(hits).font(.caption).foregroundStyle(.secondary).tabularNumbers()
            }
            if let last = rule.lastHitAt {
                Text(Formatting.relativeTime(from: last)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
            }
            Button(tr("Edit \(rule.title)"), systemImage: "pencil") {
                editing = rule; isNew = false
            }
                .labelStyle(.iconOnly)
                .buttonStyle(.plain).foregroundStyle(.secondary)
                .help(tr("Edit this rule"))
            Button(tr("Delete \(rule.title)"), systemImage: "trash") {
                model.removeCustomRule(id: rule.id)
            }
                .labelStyle(.iconOnly)
                .buttonStyle(.plain).foregroundStyle(.secondary)
                .help(tr("Delete this rule"))
        }
        .padding(.vertical, Theme.Spacing.xs)
    }

    private var menu: some View {
        Menu {
            Button(tr("Import JSON…")) { importRules(kind: .json) }
            Button(tr("Import Sigma…")) { importRules(kind: .sigma) }
            Button(tr("Export JSON…")) { exportRules() }
                .disabled(model.customRules.rules.isEmpty)
        } label: {
            Label(tr("Import or Export Rules"), systemImage: "square.and.arrow.down").labelStyle(.iconOnly)
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .help(tr("Import or export custom rules (JSON), or import a Sigma file"))
    }

    private enum ImportKind { case json, sigma }

    private func importRules(kind: ImportKind) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if kind == .json {
            panel.allowedContentTypes = [.json, .plainText]
            panel.message = tr("Choose an eNGF custom-rules JSON export (or a bare array of rules).")
        } else {
            let yaml = UTType(filenameExtension: "yml") ?? .plainText
            panel.allowedContentTypes = [yaml, UTType(filenameExtension: "yaml") ?? .plainText, .plainText, .text]
            panel.message = tr("Choose a Sigma rule file. eNGF imports the supported subset and lists what it left out.")
        }
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        let most = kind == .json ? CustomAlertRuleJSON.maxBytes : SigmaImport.maxBytes
        do {
            let data = try FileHandle(forReadingFrom: url).read(upToCount: most + 1) ?? Data()
            let (added, dropped) = model.importCustomRules(file: data, isSigma: kind == .sigma)
            report = ImportReport(summary: kind == .json ? tr("Imported \(added) rules") : tr("Imported \(added) Sigma rules"), details: dropped)
        } catch {
            report = ImportReport(summary: error.localizedDescription, details: [])
        }
    }

    private func exportRules() {
        let text: String
        do { text = try model.exportCustomRulesJSON() } catch {
            return model.fail(tr("Can’t export rules"), (error as? CustomRuleProblem)?.reason ?? error.localizedDescription)
        }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.json]
        panel.nameFieldStringValue = "eNGF alert rules.json"
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        try? text.write(to: url, atomically: true, encoding: .utf8)
    }
}

private struct CustomRuleEditorSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    private struct ClauseDraft: Identifiable {
        let id = UUID()
        var field: CustomRuleField
        var op: CustomRuleOperator
        var valuesText: String
        var upperText: String
    }

    @State private var title: String
    @State private var notes: String
    @State private var severity: AlertSeverity
    @State private var matchMode: CustomAlertRule.MatchMode
    @State private var drafts: [ClauseDraft]
    @State private var problem: String?
    private let existingID: UUID
    private let existingSigmaID: String?
    private let isNew: Bool

    init(rule: CustomAlertRule, isNew: Bool) {
        existingID = rule.id; existingSigmaID = rule.sigmaID; self.isNew = isNew
        _title = State(initialValue: rule.title)
        _notes = State(initialValue: rule.notes)
        _severity = State(initialValue: rule.severity)
        _matchMode = State(initialValue: rule.matchMode)
        _drafts = State(initialValue: rule.clauses.map {
            ClauseDraft(field: $0.field, op: $0.op, valuesText: $0.values.joined(separator: ", "),
                        upperText: $0.upperValues.joined(separator: ", "))
        })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(isNew ? tr("New alert rule") : tr("Edit alert rule")).font(.title3.weight(.semibold))
            Grid(alignment: .leading, horizontalSpacing: Theme.Spacing.m, verticalSpacing: Theme.Spacing.s) {
                GridRow {
                    Text(tr("Title")).foregroundStyle(.secondary)
                    TextField(tr("Short name you will recognise in the feed"), text: $title).textFieldStyle(.roundedBorder)
                }
                GridRow {
                    Text(tr("Severity")).foregroundStyle(.secondary)
                    Picker(tr("Severity"), selection: $severity) {
                        ForEach(AlertSeverity.allCases, id: \.self) { Text($0.title).tag($0) }
                    }.labelsHidden().fixedSize()
                    Text(tr("Match")).foregroundStyle(.secondary)
                    Picker(tr("Match"), selection: $matchMode) {
                        ForEach(CustomAlertRule.MatchMode.allCases, id: \.self) { Text($0.title).tag($0) }
                    }.labelsHidden().fixedSize()
                }
                GridRow {
                    Text(tr("Notes")).foregroundStyle(.secondary)
                    TextField(tr("Why this rule exists (optional)"), text: $notes).textFieldStyle(.roundedBorder)
                }
            }
            Divider()
            Text(tr("Conditions")).font(.callout.weight(.medium))
            ForEach($drafts) { $draft in clauseRow($draft) }
            Button {
                drafts.append(ClauseDraft(field: .domainOrSNI, op: .contains, valuesText: "", upperText: ""))
            } label: { Label(tr("Add condition"), systemImage: "plus") }
                .controlSize(.small)
            if let problem {
                Text(problem).font(.caption).foregroundStyle(Theme.denied)
            }
            HStack {
                Button(tr("Save")) { save() }.keyboardShortcut(.defaultAction)
                Button(tr("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
            }
        }
        .padding(Theme.Spacing.l)
        .frame(minWidth: 560, minHeight: 320)
    }

    @ViewBuilder private func clauseRow(_ draft: Binding<ClauseDraft>) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Picker(tr("Field"), selection: draft.field) {
                ForEach(CustomRuleField.allCases) { Text($0.title).tag($0) }
            }.labelsHidden().fixedSize()
            let supported = CustomRuleOperator.supported(for: draft.wrappedValue.field)
            Picker(tr("Operator"), selection: Binding(
                get: { supported.contains(draft.wrappedValue.op) ? draft.wrappedValue.op : supported.first! },
                set: { draft.wrappedValue.op = $0 })) {
                ForEach(supported, id: \.self) { Text($0.title).tag($0) }
            }.labelsHidden().fixedSize()
            TextField(tr("value(s), comma separated"), text: draft.valuesText).textFieldStyle(.roundedBorder)
            if draft.wrappedValue.op.takesUpperBound {
                TextField(tr("and"), text: draft.upperText).textFieldStyle(.roundedBorder).frame(width: 110)
            }
            Button(tr("Remove Condition"), systemImage: "minus.circle") {
                drafts.removeAll { $0.id == draft.wrappedValue.id }
            }
                .labelStyle(.iconOnly)
                .buttonStyle(.plain).foregroundStyle(.secondary)
                .help(tr("Remove this condition"))
        }
        .onChange(of: draft.wrappedValue.field) { _, newField in
            if !CustomRuleOperator.supported(for: newField).contains(draft.wrappedValue.op) {
                draft.wrappedValue.op = CustomRuleOperator.supported(for: newField).first!
            }
        }
    }

    private func save() {
        let clauses = drafts.map {
            CustomRuleClause(field: $0.field, op: $0.op,
                             values: $0.valuesText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) },
                             upperValues: $0.upperText.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) })
        }
        let rule = CustomAlertRule(id: existingID, title: title, notes: notes, severity: severity,
                                   matchMode: matchMode, clauses: clauses, sigmaID: existingSigmaID)
        do {
            if isNew { try model.addCustomRule(rule) } else { try model.updateCustomRule(rule) }
            dismiss()
        } catch let error as CustomRuleProblem {
            problem = shown(error.reason)
        } catch {
            problem = "\(error)"
        }
    }
}
