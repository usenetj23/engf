import SwiftUI
import ENGFCore

struct ProfileBehaviourSection: View {
    @Environment(AppModel.self) private var model
    let profile: Profile

    var body: some View {
        Section(tr("Behaviour")) {
            segmented(tr("Unknown connections"), \.mode, OperatingMode.allCases.map { ($0, $0.title) })
                .infoHelp(tr("What eNGF does with a connection no rule decides"), more: profile.mode.summary)
            segmented(tr("Incoming without a rule"), \.incomingDefault, IncomingDefault.allCases.map { ($0, $0.title) })
            segmented(tr("Local network"), \.trustsLocalNetwork, [(nil, tr("Settings")), (true, tr("Trusted##network")), (false, tr("Discovery only"))])
        }
    }

    private func segmented<V: Hashable>(_ title: String, _ field: WritableKeyPath<Profile, V>, _ options: [(V, String)]) -> some View {
        SegmentedChoice(title: title,
                        selection: Binding(get: { (model.profiles.first { $0.id == profile.id } ?? profile)[keyPath: field] },
                                           set: { new in model.editProfile(profile.id) { $0[keyPath: field] = new } }),
                        options: options)
    }
}

struct ProfileFallbackSection: View {
    @Environment(AppModel.self) private var model
    let profile: Profile

    var body: some View {
        Section(tr("Fallback")) {
            Toggle(tr("Use when no profile matches the network"), isOn: Binding(get: { profile.isFallback }, set: setFallback))
                .disabled(profile.isFallback && model.profiles.count < 2)
                .infoHelp(tr("Use this profile on networks that no profile lists"), more: explanation)
        }
    }

    private func setFallback(_ isFallback: Bool) {
        if isFallback {
            model.editProfile(profile.id) { $0.isFallback = true }
        } else {
            model.releaseFallback(profile.id)
        }
    }

    private var explanation: String {
        if profile.isFallback {
            return tr("eNGF uses this profile on networks that no profile lists. There is always exactly one fallback: turning this off hands it to the first other profile.")
        }
        guard let current = model.profiles.first(where: \.isFallback) else {
            return tr("eNGF uses the fallback on networks that no profile lists.")
        }
        return tr("eNGF currently uses “\(current.title)” on unknown networks. Turning this on makes this profile the fallback instead.")
    }
}

struct ProfileRuleGroupsSection: View {
    @Environment(AppModel.self) private var model
    let profile: Profile

    static func detail(rules: Int, isEnabled: Bool) -> String {
        isEnabled ? tr("\(rules) rules") : tr("\(rules) rules, turned off in Rules")
    }

    var body: some View {
        let choices = model.groups.map { group in
            ProfileChoice(id: group.id, title: group.title, detail: Self.detail(rules: model.rules(in: group).count, isEnabled: group.isEnabled),
                          mark: .dot(Theme.color(for: group.color)),
                          isOn: Binding(get: { profile.enabledGroupIDs.contains(group.id) },
                                        set: { model.setGroup(group.id, enabled: $0, in: profile.id) }))
        }
        Section {
            ProfileChoiceList(choices: choices, emptyText: tr("No rule groups yet. Create one on the Rules screen."))
        } header: {
            Text(tr("Rule Groups"))
                .infoHelp(tr("Rule groups this profile uses"), more: tr("Only rules in the groups switched on here apply while this profile is active."))
        }
    }
}

struct ProfileBlocklistsSection: View {
    @Environment(AppModel.self) private var model
    let profile: Profile
    @Binding var showsImporter: Bool

    static func detail(_ list: Blocklist) -> String {
        let parts = [tr("\(list.entryCount) entries"), list.sourceDescription] + (list.isEnabled ? [] : [tr("turned off in Blocklists")])
        return parts.joined(separator: ", ")
    }

    var body: some View {
        let choices = model.blocklists.map { list in
            ProfileChoice(id: list.id, title: list.name, detail: Self.detail(list), mark: .blocklist,
                          isOn: Binding(get: { profile.enabledBlocklistIDs.contains(list.id) },
                                        set: { model.setBlocklist(list.id, enabled: $0, in: profile.id, by: .window) }))
        }
        Section(tr("Blocklists")) {
            ProfileChoiceList(choices: choices, emptyText: tr("No blocklists yet."))
            Button(tr("Import List File…"), systemImage: "plus") { showsImporter = true }
                .infoHelp(tr("Import a text file as a blocklist"), more: tr("One domain, address or range per line."))
        }
    }
}

private struct ProfileChoice: Identifiable {
    enum Mark {
        case dot(Color)
        case blocklist
    }

    let id: UUID
    let title: String
    let detail: String
    let mark: Mark
    let isOn: Binding<Bool>
}

private struct ProfileChoiceList: View {
    let choices: [ProfileChoice]
    let emptyText: String

    var body: some View {
        if choices.isEmpty {
            Text(emptyText).foregroundStyle(.secondary)
        }
        ForEach(choices) { choice in
            Toggle(isOn: choice.isOn) {
                HStack(spacing: Theme.Spacing.m) {
                    mark(choice.mark).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                        Text(choice.title)
                        Text(choice.detail).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    }
                }
            }
        }
    }

    @ViewBuilder private func mark(_ mark: ProfileChoice.Mark) -> some View {
        switch mark {
        case .dot(let color): Circle().fill(color).frame(width: 9, height: 9)
        case .blocklist: Image(systemName: "nosign").foregroundStyle(.secondary).frame(width: 16)
        }
    }
}
