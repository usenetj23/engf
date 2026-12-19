import AppKit
import SwiftUI
import ENGFCore

struct PasteRulesSheet: View {
    let anchor: UUID?
    let onAdded: ([Rule]) -> Void
    let onImport: (Data, RulePaste.Content) -> Void

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var content: RulePaste.Content?
    @State private var problem: String?
    @State private var programs = Programs()

    private final class Programs {
        private var found: [String: AppRef] = [:]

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
        VStack(alignment: .leading, spacing: 12) {
            Text("Paste Rules").font(.headline)
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                .frame(minHeight: 140)
                .border(.separator)
                .accessibilityLabel("Rules as JSON")
            if let problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.denied)
                    .textSelection(.enabled)
            }
            if let content { preview(content) }
            HStack {
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                confirm
            }
        }
        .padding(20)
        .listSheetFrame(width: Theme.Sheet.medium, idealHeight: 480)
        .onChange(of: text) { read() }
    }

    @ViewBuilder
    private var confirm: some View {
        if let content, content.plainRules == nil {
            Button("Import…") { onImport(Data(text.utf8), content); dismiss() }
                .keyboardShortcut(.defaultAction)
        } else {
            Button(additions.count == 1 ? "Add 1 Rule" : "Add \(additions.count) Rules") {
                onAdded(model.pasteRules(content?.plainRules ?? [], anchor: anchor))
                dismiss()
            }
            .keyboardShortcut(.defaultAction)
            .disabled(additions.isEmpty)
        }
    }

    private func preview(_ content: RulePaste.Content) -> some View {
        let new = content.plainRules.map { _ in Set(additions.map(\.id)) }
        return List {
            ForEach(content.rules.prefix(Self.shownLimit)) { rule in
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    RuleActionIcon(action: rule.action, size: 13)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(RuleSentence.make(rule, appGroups: model.appGroups, routeText: model.routeText, serverText: model.serverText))
                            .fixedSize(horizontal: false, vertical: true)
                        let details = model.pasteDetails(of: rule)
                        if !details.isEmpty {
                            Text(details.joined(separator: ", "))
                                .font(.caption).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer()
                    if rule.isPriority { TagLabel("Priority", tone: .warning) }
                    if !rule.isEnabled { TagLabel("Off", tone: .neutral) }
                    if let new, !new.contains(rule.id) { TagLabel("Already here", tone: .neutral) }
                }
            }
            if content.rules.count > Self.shownLimit {
                Text("\(content.rules.count - Self.shownLimit) more rules")
            }
            ForEach(content.warnings.prefix(10), id: \.self) { warning in
                Label(warning, systemImage: "exclamationmark.triangle")
            }
        }
        .frame(minHeight: 140)
    }

    private func read() {
        content = nil
        problem = nil
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        let context = model.shortRuleContext(application: programs.ref)
        do { content = try RulePaste.parse(text, shortRule: context.rule) }
        catch { problem = error.localizedDescription }
    }
}
