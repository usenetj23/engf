import SwiftUI
import ENGFCore

struct ProfilesScreen: View {
    @Environment(AppModel.self) private var model
    @State private var sheet: ProfilesSheet?
    @State private var renameRequest: UUID?
    @State private var deleting: UUID?

    private var selected: Profile? { model.profiles.first { $0.id == model.selectedProfileID } }

    var body: some View {
        Group {
            if model.profiles.isEmpty {
                ContentUnavailableView {
                    Label(tr("No Profiles"), systemImage: Route.profiles.symbolName)
                } description: {
                    Text(tr("A profile decides which rule groups and blocklists apply, and can switch on automatically for a network."))
                } actions: {
                    Button(tr("New Profile")) { create() }
                }
            } else {
                ProfilesSplit { ProfileListPane(actions: listActions) } detail: { detail }
            }
        }
        .navigationTitle(Route.profiles.title)
        .navigationSubtitle(ProfileListing.subtitle(count: model.profiles.count, switchesAutomatically: model.settings.switchProfilesAutomatically))
        .toolbar { toolbar }
        .sheet(item: $sheet) { $0 }
        .modifier(ProfileDeletionDialog(target: $deleting))
        .onAppear(perform: keepSelectionValid)
        .onChange(of: model.profiles.map(\.id)) { keepSelectionValid() }
    }

    @ViewBuilder private var detail: some View {
        if let profile = selected {
            ProfileDetailView(profileID: profile.id, renameRequest: $renameRequest).id(profile.id)
        } else {
            ContentUnavailableView(tr("Select a Profile"), systemImage: Route.profiles.symbolName,
                                   description: Text(tr("Choose a profile to change its rules, blocklists and automatic switching.")))
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        let blocker = selected.flatMap { model.deletionBlocker(for: $0) }
        ToolbarItemGroup(placement: .primaryAction) {
            Menu {
                Button(tr("Public Wi-Fi")) { create(.publicWiFi) }
                Button(tr("AI Agent…")) { sheet = .agentSetup }
                Button(tr("Package Managers…")) { sheet = .packageManagerSetup }
            } label: {
                Label(tr("New Profile"), systemImage: "plus")
            } primaryAction: {
                create()
            }
            .help(tr("New Profile"))
            .accessibilityLabel(tr("New Profile"))
            Button { selected.map { duplicate($0.id) } } label: { Label(tr("Duplicate"), systemImage: "plus.square.on.square") }
                .keyboardShortcut("d", modifiers: .command)
                .disabled(selected == nil)
                .help(tr("Duplicate Profile"))
            Button { selected.map(requestDelete) } label: { Label(tr("Delete"), systemImage: "trash") }
                .disabled(selected == nil || blocker != nil)
                .help(blocker ?? tr("Delete Profile…"))
            Button { sheet = .knownNetworks } label: { Label(tr("Known Networks"), systemImage: "wifi") }
                .help(tr("Known Networks"))
        }
    }

    private var listActions: ProfileListPane.Actions {
        .init(create: { create() }, rename: startRenaming, duplicate: duplicate, delete: requestDelete,
              showWhereUsed: { sheet = .whereUsed(WhereUsedItem(title: $0.name, target: .profile($0.id))) })
    }

    private func create(_ preset: AppModel.ProfilePreset = .standard) {
        let name = ProfileListing.freshName(for: preset, taken: model.profiles.map(\.name))
        startRenaming(model.addProfile(name: name, preset: preset).id)
    }

    private func duplicate(_ id: UUID) {
        guard let copy = model.duplicateProfile(id) else { return }
        startRenaming(copy.id)
    }

    private func startRenaming(_ id: UUID) {
        model.selectedProfileID = id
        renameRequest = id
    }

    private func requestDelete(_ profile: Profile) {
        if let reason = model.deletionBlocker(for: profile) {
            model.reportUndeletable(profile, reason: reason)
        } else {
            deleting = profile.id
        }
    }

    private func keepSelectionValid() {
        let ids = model.profiles.map(\.id)
        if let id = model.selectedProfileID, ids.contains(id) { return }
        model.selectedProfileID = model.activeProfileID.flatMap { ids.contains($0) ? $0 : nil } ?? ids.first
    }
}

private enum ProfilesSheet: Identifiable, View {
    case knownNetworks
    case agentSetup
    case packageManagerSetup
    case whereUsed(WhereUsedItem)

    var id: String {
        switch self {
        case .knownNetworks: "known-networks"
        case .agentSetup: "agent-setup"
        case .packageManagerSetup: "package-manager-setup"
        case .whereUsed(let item): "where-used-\(item.target)"
        }
    }

    var body: some View {
        switch self {
        case .knownNetworks: KnownNetworksSheet()
        case .agentSetup: AgentProfileSheet()
        case .packageManagerSetup: AgentProfileSheet(template: .packageManagers)
        case .whereUsed(let item): WhereUsedSheet(title: item.title, target: item.target)
        }
    }
}

private struct ProfileDeletionDialog: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var target: UUID?

    private var profile: Profile? { model.profiles.first { $0.id == target } }

    func body(content: Content) -> some View {
        content.confirmationDialog(profile.map { tr("Delete “\($0.title)”?") } ?? tr("Delete this profile?"),
                                   isPresented: $target.isPresent(),
                                   titleVisibility: .visible) {
            Button(tr("Delete Profile"), role: .destructive, action: delete)
            Button(tr("Cancel"), role: .cancel) { target = nil }
        } message: {
            Text(tr("This removes the profile and its automatic-switching settings. Rules, groups and blocklists are kept."))
        }
    }

    private func delete() {
        guard let id = target else { return }
        target = nil
        let next = ProfileListing.neighbour(of: id, in: model.profiles.map(\.id))
        if model.deleteProfile(id) {
            if model.selectedProfileID == id { model.selectedProfileID = next }
        } else if let profile = model.profiles.first(where: { $0.id == id }), let blocker = model.deletionBlocker(for: profile) {
            model.reportUndeletable(profile, reason: blocker)
        }
    }
}

private extension AppModel {
    func reportUndeletable(_ profile: Profile, reason: String) {
        lastError = ModelError(title: tr("Can’t Delete “\(profile.title)”"), message: reason)
    }
}

private struct ProfilesSplit<ListPane: View, Detail: View>: View {
    @ViewBuilder let list: ListPane
    @ViewBuilder let detail: Detail

    private static var listMinWidth: CGFloat { 240 }
    private static var detailMinWidth: CGFloat { 420 }

    var body: some View {
        GeometryReader { proxy in
            if proxy.size.width < Self.listMinWidth + Self.detailMinWidth {
                VSplitView {
                    list.frame(minHeight: 120, idealHeight: 220)
                    detail.frame(minHeight: 240, maxHeight: .infinity)
                }
            } else {
                HSplitView {
                    list.frame(minWidth: Self.listMinWidth, idealWidth: 290, maxWidth: 380)
                    detail.frame(minWidth: Self.detailMinWidth, maxWidth: .infinity)
                }
            }
        }
    }
}

enum ProfileListing {
    static func subtitle(count: Int, switchesAutomatically: Bool) -> String {
        switchesAutomatically ? tr("\(count) profiles, switching automatically by network") : tr("\(count) profiles, automatic switching is off")
    }

    static func freshName(for preset: AppModel.ProfilePreset, taken: [String]) -> String {
        let base = preset == .publicWiFi ? tr("Public Wi-Fi") : tr("New Profile")
        let used = Set(taken)
        guard used.contains(base) else { return base }
        let number = (2...).first { !used.contains("\(base) \($0)") } ?? 2
        return "\(base) \(number)"
    }

    static func neighbour(of id: UUID, in ids: [UUID]) -> UUID? {
        guard let index = ids.firstIndex(of: id) else { return nil }
        return ids.indices.contains(index + 1) ? ids[index + 1] : index > 0 ? ids[index - 1] : nil
    }
}

#Preview("Profiles") { ProfilesScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
