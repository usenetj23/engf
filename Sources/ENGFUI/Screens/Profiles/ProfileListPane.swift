import SwiftUI
import ENGFCore

struct ProfileListPane: View {
    struct Actions {
        let create: () -> Void
        let rename: (UUID) -> Void
        let duplicate: (UUID) -> Void
        let delete: (Profile) -> Void
        let showWhereUsed: (Profile) -> Void
    }

    @Environment(AppModel.self) private var model
    let actions: Actions

    var body: some View {
        @Bindable var model = model
        List(selection: $model.selectedProfileID) {
            ForEach(model.profiles) { profile in
                ProfileListRow(profile: profile, isActive: profile.id == model.activeProfileID).tag(profile.id)
            }
        }
        .listStyle(.inset)
        .onDeleteCommand {
            if let profile = model.profiles.first(where: { $0.id == model.selectedProfileID }) { actions.delete(profile) }
        }
        .contextMenu(forSelectionType: UUID.self) { ids in
            if let profile = ids.first.flatMap({ id in model.profiles.first { $0.id == id } }) {
                items(for: profile)
            } else {
                Button(tr("New Profile"), systemImage: "plus", action: actions.create)
            }
        }
        .accessibilityLabel(tr("Profiles"))
    }

    @ViewBuilder private func items(for profile: Profile) -> some View {
        if profile.id != model.activeProfileID, model.isHere(profile.machineID) {
            Button(tr("Activate"), systemImage: "checkmark.circle") { model.switchProfile(profile.id, by: .user) }
        }
        Button(tr("Rename"), systemImage: "pencil") { actions.rename(profile.id) }
        Button(tr("Duplicate"), systemImage: "plus.square.on.square") { actions.duplicate(profile.id) }
        Button(tr("Where Used…"), systemImage: "link") { actions.showWhereUsed(profile) }
        Divider()
        Button(tr("Delete…"), systemImage: "trash", role: .destructive) { actions.delete(profile) }
            .disabled(model.deletionBlocker(for: profile) != nil)
    }
}

private struct ProfileListRow: View {
    @Environment(AppModel.self) private var model
    let profile: Profile
    let isActive: Bool

    var body: some View {
        let isHere = model.isHere(profile.machineID)
        let detail = profile.subtitle(boundNetworks: model.networks(of: profile.id).count)
        HStack(spacing: Theme.Spacing.m) {
            ProfileIconTile(symbol: profile.symbolName, size: 32)
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                HStack(spacing: Theme.Spacing.row) {
                    Text(profile.title).fontWeight(.medium).lineLimit(1)
                    if isActive { TagLabel(tr("Active"), tone: .success) }
                    if !isHere { TagLabel(tr("Other Mac"), tone: .warning) }
                }
                Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, Theme.Spacing.xs)
        .opacity(isHere ? 1 : 0.5)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(isActive ? tr("\(profile.title), active. \(detail)") : "\(profile.title). \(detail)")
    }
}
