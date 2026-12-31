import ENGFCore
import SwiftUI

struct RuleActionFields: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: RuleDraft

    var body: some View {
        Section {
            HStack(spacing: Theme.Spacing.s) {
                ForEach([RuleAction.allow, .deny, .ask, .pass], id: \.self, content: choice)
            }
            .accessibilityElement(children: .contain)
            .accessibilityLabel(tr("Action"))
            if draft.action == .ask || draft.scheduledAction == .ask {
                Toggle(tr("Block unless I allow"), isOn: $draft.blocksUnlessAllowed)
            }
        }
        Section {
            Toggle(tr("Enabled"), isOn: $draft.isEnabled)
            Toggle(tr("Priority rule"), isOn: $draft.isPriority).disabled(model.isTopToBottom)
                .help(tr("Decides before every rule that is not a priority rule, and before blocklists."))
        }
        Section(tr("Also")) { RuleExtraFields(extras: $draft.extras) }
    }

    private func choice(_ action: RuleAction) -> some View {
        let isChosen = draft.action == action
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.inset, style: .continuous)
        return Button { draft.action = action } label: {
            VStack(spacing: Theme.Spacing.row) {
                SymbolTile(symbol: action.symbolName, color: action.color, size: 32)
                Text(action == .pass ? tr("Continue") : action.title).font(.callout.weight(isChosen ? .semibold : .regular))
            }
            .frame(maxWidth: .infinity).padding(.vertical, 10)
            .background(isChosen ? AnyShapeStyle(action.color.opacity(0.12)) : AnyShapeStyle(.fill.quaternary), in: shape)
            .overlay(shape.strokeBorder(isChosen ? action.color : Theme.hairline.opacity(0.35), lineWidth: isChosen ? 1.5 : 1))
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        .help(hint(action))
        .accessibilityAddTraits(isChosen ? .isSelected : [])
    }

    private func hint(_ action: RuleAction) -> String {
        switch action {
        case .allow: tr("Matching connections go through.")
        case .deny: tr("Matching connections are blocked.")
        case .ask: tr("eNGF asks you each time a matching connection is attempted.")
        case .pass: tr("Decides nothing: the rules after this one are still checked.")
        }
    }
}

private struct RuleExtraFields: View {
    @Environment(AppModel.self) private var model
    @Binding var extras: RuleExtras

    var body: some View {
        Toggle(tr("Show notification"), isOn: $extras.alert)
        Toggle(tr("Save packet capture"), isOn: $extras.capture)
        Picker(tr("Play sound"), selection: $extras.sound) {
            Text(tr("No sound")).tag(String?.none)
            ForEach(SystemSounds.names, id: \.self) { Text($0).tag(Optional($0)) }
        }
        .onChange(of: extras.sound) { _, name in if let name { SystemSounds.play(name) } }
        Picker(tr("Add server to"), selection: $extras.hostGroupID) {
            Text(tr("No host group")).tag(UUID?.none)
            ForEach(model.hostGroups.filter { $0.kind == .group }) { Text($0.name).tag(Optional($0.id)) }
        }
        Picker(tr("Add application to"), selection: $extras.appGroupID) {
            Text(tr("No application group")).tag(UUID?.none)
            ForEach(model.appGroups) { Text($0.name).tag(Optional($0.id)) }
        }
    }
}

struct RuleTimeFields: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: RuleDraft

    var body: some View {
        Section(tr("Lifetime")) {
            Picker(tr("Keep##lifetime"), selection: $draft.lifetime) {
                Text(tr("Forever")).tag(RuleDraft.LifetimeChoice.forever)
                Text(draft.appRef.map { tr("Until \($0.name) Quits") } ?? tr("Until the App Quits")).tag(RuleDraft.LifetimeChoice.untilQuit).disabled(draft.appKind != .app)
                Text(tr("Until Logout")).tag(RuleDraft.LifetimeChoice.untilLogout)
                Text(tr("Until Restart")).tag(RuleDraft.LifetimeChoice.untilRestart)
                ForEach(AlertDecision.Remember.allCases.filter { $0.duration != nil }, id: \.self) {
                    Text(tr("For \($0.title)")).tag(RuleDraft.LifetimeChoice.duration($0))
                }
                Text(tr("Until a Date…")).tag(RuleDraft.LifetimeChoice.until)
            }
            if draft.lifetime == .until {
                DatePicker(tr("Expires"), selection: $draft.untilDate, in: Date()..., displayedComponents: [.date, .hourAndMinute])
            }
        }
        if !model.schedules.isEmpty || draft.scheduleID != nil {
            Section(tr("Schedule")) {
                SchedulePicker(title: tr("Schedule"), selection: Binding(get: { draft.scheduleID }, set: { draft.chooseSchedule($0) }))
                if draft.scheduleID != nil, draft.action != .pass {
                    Picker(tr("During the schedule"), selection: $draft.scheduledAction) {
                        ForEach([RuleAction.allow, .deny, .ask], id: \.self) { Text($0.title).tag(Optional($0)) }
                        Text(tr("Apply the rule only then")).tag(RuleAction?.none)
                    }
                }
            }
        }
    }
}

struct RuleDetailFields: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: RuleDraft
    @Binding var profileChanges: [UUID: Bool]
    @State private var isNamingGroup = false
    @State private var groupName = ""

    var body: some View {
        Section {
            TextField(tr("Name"), text: $draft.name, prompt: Text(generatedName))
            TextField(tr("Notes"), text: $draft.notes, axis: .vertical).lineLimit(2...5)
        }
        Section(tr("Group")) {
            Picker(tr("Group"), selection: $draft.groupID) {
                ForEach(model.groups) { group in
                    Label { Text(group.title) } icon: { Image(systemName: "circle.fill").foregroundStyle(Theme.color(for: group.color)) }.tag(group.id)
                }
            }
            .onChange(of: draft.groupID) { profileChanges = [:] }
            if let group = model.group(id: draft.groupID) { LabeledContent(tr("Profiles with this group")) { profiles(group) } }
            LabeledContent(tr("New group")) {
                Button(tr("New Group…")) { groupName = ""; isNamingGroup = true }
                    .alert(tr("New Rule Group"), isPresented: $isNamingGroup) {
                        TextField(tr("Name"), text: $groupName)
                        Button(tr("Create"), action: createGroup)
                        Button(tr("Cancel"), role: .cancel) {}
                    }
            }
        }
        Section {
            Toggle(tr("Only on this Mac"), isOn: Binding(get: { draft.machineID != nil },
                                                      set: { draft.machineID = $0 ? model.settings.ruleSyncID : nil }))
        }
    }

    private var generatedName: String {
        let name = shown(draft.generatedTitle(appGroups: model.appGroups))
        return name.isEmpty ? tr("Optional") : name
    }

    private func isOn(_ group: RuleGroup, in profile: Profile) -> Bool {
        profileChanges[profile.id] ?? profile.enabledGroupIDs.contains(group.id)
    }

    private func profiles(_ group: RuleGroup) -> some View {
        let on = model.profiles.filter { isOn(group, in: $0) }
        return Menu(on.isEmpty ? tr("No profiles") : on.count == model.profiles.count ? tr("All profiles") : on.map(\.title).joined(separator: ", ")) {
            ForEach(model.profiles) { profile in
                Toggle(profile.id == model.activeProfileID ? tr("\(profile.title) (active)") : profile.title,
                       isOn: Binding(get: { isOn(group, in: profile) }, set: { profileChanges[profile.id] = $0 }))
            }
        }
        .fixedSize()
    }

    private func createGroup() {
        let name = groupName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        draft.groupID = model.addGroup(name: name, color: model.nextGroupColor).id
    }
}
