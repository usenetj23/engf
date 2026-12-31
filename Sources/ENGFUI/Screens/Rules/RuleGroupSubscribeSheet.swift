import ENGFCore
import SwiftUI

struct RuleGroupSubscribeSheet: View {
    let group: RuleGroup?

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var address = ""
    @State private var preview: RuleGroupPreview?
    @State private var problem: String?
    @State private var download: Task<Void, Never>?
    @State private var isApplying = false

    private static let shownRules = 100

    init(group: RuleGroup?, preview: RuleGroupPreview? = nil) {
        self.group = group
        _preview = State(initialValue: preview)
    }

    private var typedURL: URL? {
        group.flatMap { model.ruleSubscription(ofGroup: $0.id)?.url } ?? BlocklistDownload.subscriptionURL(address)
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                addressSection
                if let preview {
                    contents(preview)
                    leftOut(preview)
                    newRules(preview)
                }
            }
            .formStyle(.grouped)
            Divider()
            buttons.padding(Theme.Spacing.m)
        }
        .listSheetFrame(width: Theme.Sheet.medium, idealHeight: 520)
        .onAppear { if group != nil, preview == nil { load() } }
        .onDisappear { download?.cancel() }
        .onChange(of: address) { download?.cancel(); download = nil; preview = nil; problem = nil }
    }

    private var addressSection: some View {
        Section(group.map { tr("Update “\($0.name)”") } ?? tr("Subscribe to Rules")) {
            if group != nil {
                LabeledContent(tr("Address")) { Text(typedURL?.absoluteString ?? "").textSelection(.enabled).lineLimit(3).truncationMode(.middle) }
            } else {
                TextField(tr("Address"), text: $address, prompt: Text(verbatim: "https://example.com/rules.lsrules"))
                    .textContentType(.URL)
                    .onSubmit(load)
                    .infoHelp(tr("A rule file (.lsrules) over HTTPS. eNGF takes only its Deny rules and lists."),
                              more: tr("The address of a rule file (.lsrules) over HTTPS. eNGF takes only its Deny rules and lists of servers to block, never a rule that allows, asks or has priority. It downloads the file again every week, changes only the rules that came from it, and leaves a rule you turned off or deleted that way."))
            }
            if download != nil {
                HStack {
                    ProgressView().controlSize(.small)
                    Text(tr("Downloading")).foregroundStyle(.secondary)
                }
            }
            if let problem {
                Label(problem, systemImage: "exclamationmark.triangle.fill").foregroundStyle(Theme.denied).textSelection(.enabled)
            }
        }
    }

    private func contents(_ preview: RuleGroupPreview) -> some View {
        Section(tr("Changes##rules")) {
            if preview.isShrunken {
                Label(tr("The file holds much less than before. It may be damaged."), systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.attention)
            }
            if group == nil { LabeledContent(tr("Group"), value: preview.content.name) }
            LabeledContent(tr("Deny rules added"), value: Formatting.count(preview.added.count)).tabularNumbers()
            if group != nil { LabeledContent(tr("Deny rules removed"), value: Formatting.count(preview.removed)).tabularNumbers() }
            LabeledContent(tr("Blocklist entries"), value: group == nil ? Formatting.count(preview.entries.count)
                : tr("\(Formatting.count(preview.entries.count)) (now \(Formatting.count(preview.entriesBefore)))")).tabularNumbers()
        }
    }

    @ViewBuilder
    private func leftOut(_ preview: RuleGroupPreview) -> some View {
        let left = preview.content.notTaken
        let reasons = [(tr("Allow rules"), left.allow), (tr("Ask rules"), left.ask), (tr("Turned off in the file"), left.turnedOff),
                       (tr("Would block too much"), left.tooBroad), (tr("Not understood"), left.notUnderstood),
                       (tr("Too many for top to bottom order"), preview.leftOut)].filter { $0.1 > 0 }
        if !reasons.isEmpty {
            Section(tr("Not Taken")) {
                ForEach(reasons, id: \.0) { LabeledContent($0.0, value: Formatting.count($0.1)).tabularNumbers() }
            }
        }
    }

    @ViewBuilder
    private func newRules(_ preview: RuleGroupPreview) -> some View {
        if !preview.added.isEmpty {
            Section(tr("New Rules")) {
                ForEach(preview.added.prefix(Self.shownRules)) { rule in
                    Text(RuleSentence.make(rule, appGroups: model.appGroups)).fixedSize(horizontal: false, vertical: true)
                }
                if preview.added.count > Self.shownRules { Text(tr("\(preview.added.count - Self.shownRules) more rules")) }
            }
        }
    }

    private var buttons: some View {
        HStack {
            Spacer()
            Button(tr("Cancel"), role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
            if let preview {
                Button(group == nil ? tr("Subscribe") : tr("Update")) { take(preview) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(isApplying)
            } else {
                Button(tr("Preview"), action: load)
                    .keyboardShortcut(.defaultAction)
                    .disabled(typedURL == nil || download != nil)
            }
        }
    }

    private func load() {
        guard let url = typedURL, download == nil else { return }
        problem = nil
        download = Task {
            let result: Result<RuleGroupPreview, Error>
            do { result = .success(try await model.previewRuleGroup(url: url, updating: group?.id)) } catch { result = .failure(error) }
            guard !Task.isCancelled else { return }
            download = nil
            switch result {
            case .success(let loaded): preview = loaded
            case .failure(let error): problem = error.localizedDescription
            }
        }
    }

    private func take(_ shown: RuleGroupPreview) {
        isApplying = true
        Task {
            defer { isApplying = false }
            guard model.isCurrent(shown) else { preview = nil; load(); return }
            guard let id = await model.takeRuleGroup(shown) else { return }
            if group == nil { model.rulesScope = .group(id) }
            dismiss()
        }
    }
}

#Preview("Subscribe to Rules") { RuleGroupSubscribeSheet(group: nil).environment(AppModel.preview) }
