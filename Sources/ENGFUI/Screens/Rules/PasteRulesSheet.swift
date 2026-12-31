import AppKit
import SwiftUI
import ENGFCore

struct PasteRulesSheet: View {
    let anchor: UUID?
    var describes = false
    let onAdded: ([Rule]) -> Void
    let onImport: (Data, RulePaste.Content) -> Void

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var content: RulePaste.Content?
    @State private var problem: String?
    @State private var programs = Programs()
    @State private var description = ""
    @State private var writing: Task<Void, Never>?

    private final class Programs {
        private var found: [String: AppRef] = [:]
        private(set) var schedules: [Schedule] = []

        func schedule(_ days: Set<Int>, _ hours: [Schedule.Window]) -> Schedule {
            if let known = schedules.first(where: { $0.weekdays == days && $0.windows == hours }) { return known }
            var made = Schedule(name: "", weekdays: days, windows: hours)
            made.name = made.summary()
            schedules.append(made)
            return made
        }

        func ref(_ written: String) -> AppRef? {
            if let known = found[written] { return known }
            let url = written.hasPrefix("/") ? URL(fileURLWithPath: written)
                : NSWorkspace.shared.urlForApplication(withBundleIdentifier: written)
            guard let url, FileManager.default.fileExists(atPath: url.path),
                  let ref = AppCatalog.candidate(forFileAt: url)?.ref() else { return nil }
            found[written] = ref
            return ref
        }
    }

    private static let shownLimit = 200

    private var additions: [Rule] { content?.plainRules.map(model.newAmongPasted) ?? [] }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(describes ? tr("Describe Rules") : tr("Paste Rules")).font(.headline)
            if describes { describer }
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                .frame(minHeight: 140)
                .border(.separator)
                .accessibilityLabel(tr("Rules as JSON"))
            if let problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.denied)
                    .textSelection(.enabled)
            }
            if let content { preview(content) }
            HStack {
                Spacer()
                Button(tr("Cancel"), role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                confirm
            }
        }
        .padding(Theme.Spacing.sheet)
        .listSheetFrame(width: Theme.Sheet.medium, idealHeight: 480)
        .onChange(of: text) { read() }
    }

    private var describer: some View {
        HStack(alignment: .firstTextBaseline) {
            TextField(tr("Description"), text: $description, prompt: Text(tr("Block Slack after 18:00 on weekdays")), axis: .vertical)
                .lineLimit(1...4)
                .labelsHidden()
                .onSubmit(write)
            if writing == nil {
                Button(tr("Write Rules"), action: write)
                    .disabled(!model.aiConfigured || description.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            } else {
                ProgressView().controlSize(.small)
                Button(tr("Stop")) { writing?.cancel(); writing = nil }
            }
        }
        .onDisappear { writing?.cancel() }
    }

    private func write() {
        guard writing == nil, model.aiConfigured, !description.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        text = ""
        problem = nil
        writing = Task {
            do {
                let written = try await model.rulesText(describedAs: description)
                guard !Task.isCancelled else { return }
                text = written
            } catch {
                guard !Task.isCancelled else { return }
                problem = error.localizedDescription
            }
            writing = nil
        }
    }

    @ViewBuilder
    private var confirm: some View {
        if let content, content.plainRules == nil {
            Button(tr("Import…")) { onImport(Data(text.utf8), content); dismiss() }
                .keyboardShortcut(.defaultAction)
        } else {
            Button(additions.count == 1 ? tr("Add 1 Rule") : tr("Add \(additions.count) Rules")) {
                onAdded(model.pasteRules(content?.plainRules ?? [], anchor: anchor, schedules: programs.schedules))
                dismiss()
            }
            .keyboardShortcut(describes ? nil : .defaultAction)
            .disabled(additions.isEmpty)
        }
    }

    private func preview(_ content: RulePaste.Content) -> some View {
        let new = content.plainRules.map { _ in Set(additions.map(\.id)) }
        return List {
            ForEach(content.rules.prefix(Self.shownLimit)) { rule in
                HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                    RuleActionIcon(action: rule.action, size: 13)
                    VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                        Text(RuleSentence.make(rule, appGroups: model.appGroups, routeText: model.routeText, serverText: model.serverText))
                            .fixedSize(horizontal: false, vertical: true)
                        let details = model.pasteDetails(of: rule, new: programs.schedules)
                        if !details.isEmpty {
                            Text(details.joined(separator: ", "))
                                .font(.caption).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer()
                    if rule.isPriority { TagLabel(tr("Priority"), tone: .warning) }
                    if !rule.isEnabled { TagLabel(tr("Off##rule"), tone: .neutral) }
                    if let new, !new.contains(rule.id) { TagLabel(tr("Already here"), tone: .neutral) }
                }
            }
            if content.rules.count > Self.shownLimit {
                Text(tr("\(content.rules.count - Self.shownLimit) more rules"))
            }
            ForEach(content.warnings.prefix(10), id: \.self) { warning in
                Label(shown(warning), systemImage: "exclamationmark.triangle")
            }
        }
        .frame(minHeight: 140)
    }

    private func read() {
        content = nil
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        var context = model.shortRuleContext(application: programs.ref)
        context.newSchedule = programs.schedule
        problem = nil
        do { content = try RulePaste.parse(text, shortRule: context.rule) }
        catch { problem = error.localizedDescription }
    }
}
