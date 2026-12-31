import SwiftUI
import ENGFCore

struct LearningReviewSheet: View {
    private enum Choice: Hashable { case ask, listed, anywhere, block }

    @Environment(AppModel.self) private var model
    @State private var items: [LearnedApp] = []
    @State private var choices: [String: Choice] = [:]
    @State private var unticked: [String: Set<ServerMatcher>] = [:]

    var body: some View {
        VStack(spacing: 0) {
            Text(tr("What your applications did")).font(.title2.weight(.semibold)).padding(Theme.Spacing.l)
            Divider()
            if items.isEmpty {
                ContentUnavailableView(tr("Nothing to review"), systemImage: "checkmark.circle")
            } else {
                List(items) { item in row(item) }
            }
            Divider()
            footer.padding(Theme.Spacing.l)
        }
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 560)
        .onAppear { items = model.learningReview() }
    }

    private func suggestionTitle(_ advice: LearningSuggestion.Advice) -> String {
        switch advice {
        case .ask: tr("Ask Me")
        case .allowServers(let except) where except.isEmpty: tr("Allow These Servers")
        case .allowServers(let except): tr("Allow These Servers except \(except.count) trackers")
        }
    }


    private var footer: some View {
        HStack {
            Menu(tr("Set All")) {
                Button(tr("Use Suggestions")) { useSuggestions() }
                Button(tr("Ask Me")) { setAll(.ask) }
                Button(tr("Allow These Servers")) { setAll(.listed) }
            }
            .fixedSize()
            .disabled(items.isEmpty)
            Spacer()
            if items.isEmpty {
                Button(tr("Done")) { model.dismissLearningReview() }.keyboardShortcut(.defaultAction)
            } else {
                Button(tr("Later")) { model.isLearningReviewShown = false }.keyboardShortcut(.cancelAction)
                Button(tr("Apply")) { model.applyLearningReview(answers) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
            }
        }
    }

    private var answers: [String: LearningAnswer] {
        Dictionary(uniqueKeysWithValues: items.map { item in
            let answer: LearningAnswer = switch choices[item.id] ?? .ask {
            case .ask: .ask
            case .listed: .allowListed(Set(item.servers.map(\.id)).subtracting(unticked[item.id] ?? []))
            case .anywhere: .allowAnywhere
            case .block: .block
            }
            return (item.id, answer)
        })
    }

    private func useSuggestions() {
        for item in items {
            switch item.suggestion.advice {
            case .ask:
                choices[item.id] = .ask
            case .allowServers(let except):
                choices[item.id] = item.servers.isEmpty ? .ask : .listed
                unticked[item.id] = except
            }
        }
    }

    private func setAll(_ choice: Choice) {
        for item in items { choices[item.id] = choice == .listed && item.servers.isEmpty ? .ask : choice }
    }

    private func row(_ item: LearnedApp) -> some View {
        DisclosureGroup {
            ForEach(item.servers) { server in
                Toggle(server.title, isOn: Binding(
                    get: { !(unticked[item.id]?.contains(server.id) ?? false) },
                    set: { on in
                        if on { unticked[item.id]?.remove(server.id) } else { unticked[item.id, default: []].insert(server.id) }
                    }))
                    .toggleStyle(.checkbox)
                    .disabled(choices[item.id] != .listed)
            }
        } label: {
            HStack(spacing: Theme.Spacing.m) {
                AppIconTile(app: item.app, size: 28)
                VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                    Text(item.app.name)
                    Text(item.app.signing.summary)
                        .font(.callout)
                        .foregroundStyle(item.app.signing.isVerified ? Color.secondary : Theme.attention)
                    Text(tr("\(item.servers.count) servers, \(item.connectionCount) connections"))
                        .font(.callout).foregroundStyle(.secondary)
                    Text(tr("Suggested: \(suggestionTitle(item.suggestion.advice)). \(item.suggestion.reason)"))
                        .font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Picker(tr("Rule for \(item.app.name)"), selection: Binding(
                    get: { choices[item.id] ?? .ask }, set: { choices[item.id] = $0 })) {
                    Text(tr("Ask Me")).tag(Choice.ask)
                    if !item.servers.isEmpty { Text(tr("Allow These Servers")).tag(Choice.listed) }
                    Text(tr("Allow Anywhere")).tag(Choice.anywhere)
                    Text(tr("Block")).tag(Choice.block)
                }
                .labelsHidden()
                .fixedSize()
            }
        }
    }
}
