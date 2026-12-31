import ENGFCore
import SwiftUI

struct BlocklistCheckCard: View {
    @Environment(AppModel.self) private var model
    var onShowList: (UUID) -> Void

    @State private var query = ""
    @State private var answer: BlocklistCheck = .empty
    @FocusState private var isFieldFocused: Bool

    private static let pause = Duration.milliseconds(200)

    private struct Inputs: Hashable {
        var query: String
        var lists: [ListState]
    }

    private struct ListState: Hashable {
        var id: UUID
        var isEnabled: Bool
        var entries: Int
    }

    private var inputs: Inputs {
        Inputs(query: query, lists: model.blocklists.map { ListState(id: $0.id, isEnabled: $0.isEnabled, entries: $0.entries.count) })
    }

    var body: some View {
        Card {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                Text(tr("Check an address")).font(.egSectionTitle)
                field
                outcome
            }
        }
        .task(id: inputs) { await check() }
    }

    private var field: some View {
        HStack(spacing: Theme.Spacing.s) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary).accessibilityHidden(true)
            TextField(tr("Domain or IP address"), text: $query)
                .textFieldStyle(.plain)
                .font(.egMonoSmall)
                .autocorrectionDisabled()
                .focused($isFieldFocused)
                .accessibilityLabel(tr("Domain or IP address to check"))
            if !query.isEmpty {
                Button { query = "" } label: { Image(systemName: "xmark.circle.fill") }
                    .buttonStyle(.plain)
                    .foregroundStyle(.secondary)
                    .help(tr("Clear address"))
                    .accessibilityLabel(tr("Clear address"))
            }
        }
        .padding(.horizontal, Theme.Spacing.m)
        .padding(.vertical, 7)
        .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
    }

    private func check() async {
        let asked = query
        guard !asked.trimmingCharacters(in: .whitespaces).isEmpty else {
            answer = .empty
            return
        }
        try? await Task.sleep(for: Self.pause)
        if Task.isCancelled { return }
        answer = model.checkBlocklists(asked)
    }

    private var outcome: some View {
        let list = answer.list.flatMap { found in model.blocklists.first { $0.name == found.name && $0.isEnabled == found.isEnabled } }
        return CheckOutcome(answer: answer) {
            if let list {
                Button(tr("Show List")) { onShowList(list.id) }
                if list.isEnabled {
                    Button(tr("Allow Exception…")) { model.presentBlocklistException(for: list, query: query) }
                        .help(tr("Create an allow rule that overrides this list for this address"))
                }
            }
        }
    }
}

nonisolated extension BlocklistCheck {
    var list: (name: String, isEnabled: Bool)? {
        switch self {
        case .blocked(let name, _): (name, true)
        case .onDisabledList(let name): (name, false)
        case .empty, .clear: nil
        }
    }

    var message: String {
        switch self {
        case .empty: tr("Type a domain or IP address to see which list, if any, blocks it.")
        case .blocked(let name, let entry): tr("Blocked by “\(name)”. It matches \(entry).")
        case .onDisabledList(let name): tr("Not blocked. It is on “\(name)”, but that list is turned off.")
        case .clear: tr("Not on any enabled list. Your rules and mode still decide this connection.")
        }
    }
}

private struct CheckOutcome<Actions: View>: View {
    let answer: BlocklistCheck
    @ViewBuilder var actions: Actions

    private var look: (symbol: String, tone: Color?) {
        switch answer {
        case .empty: ("info.circle", nil)
        case .blocked: ("minus.circle.fill", Theme.denied)
        case .onDisabledList, .clear: ("checkmark.circle.fill", Theme.allowed)
        }
    }

    var body: some View {
        let (symbol, tone) = look
        HStack(spacing: Theme.Spacing.s) {
            Image(systemName: symbol).foregroundStyle(tone ?? .secondary).accessibilityHidden(true)
            Text(answer.message).font(.callout).frame(maxWidth: .infinity, alignment: .leading)
            actions.controlSize(.small)
        }
        .padding(.horizontal, Theme.Spacing.m)
        .padding(.vertical, Theme.Spacing.s)
        .background((tone ?? .secondary).opacity(0.1), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .accessibilityElement(children: .contain)
    }
}
