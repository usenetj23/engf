import SwiftUI
import ENGFCore

struct MenuBarSwitches: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: MenuBarMetrics.spacing) {
            profileMenu
            hostsMenu
        }
        .panelTileControls()
        .frame(height: MenuBarMetrics.tile)
    }


    private var profileMenu: some View {
        let active = model.activeProfile
        return Menu {
            Picker(tr("Profile"), selection: Binding<UUID?>(get: { model.activeProfileID }, set: chooseProfile)) {
                ForEach(model.profiles.filter { model.isHere($0.machineID) }) { profile in
                    Label(profile.title, systemImage: profile.symbolName).tag(UUID?.some(profile.id))
                }
            }
            .pickerStyle(.inline)
            Divider()
            Button(tr("Edit Profiles…")) { model.navigate(to: .profiles) }
        } label: {
            SwitchTile(title: tr("Profile"), value: active?.title ?? tr("None"), symbol: active?.symbolName ?? "person.crop.circle",
                       color: active == nil ? .secondary : Theme.accent)
        }
    }

    private func chooseProfile(_ id: UUID?) {
        guard let id else { return }
        model.switchProfile(id, by: .user)
    }


    private var hostsMenu: some View {
        let active = model.activeHostsProfile
        let applied = model.hostsAreApplied
        return Menu {
            ForEach(model.hostsProfiles) { profile in
                Toggle(profile.name, isOn: Binding(get: { profile.isEnabled },
                                                   set: { on in Task { await model.switchHostsProfile(profile.id, on) } }))
                    .disabled(model.isSettingsLocked)
            }
            if !model.hostsProfiles.isEmpty { Divider() }
            Button(tr("Flush DNS")) { Task { await model.flushDNS() } }
            Button(tr("Edit Hosts Files…")) { model.navigate(to: .hosts) }
        } label: {
            SwitchTile(title: tr("Hosts File"), value: active.map { applied ? $0.name : tr("Not applied") } ?? tr("Off"), symbol: "doc.text",
                       color: active == nil ? .secondary : applied ? Theme.allowed : Theme.attention)
        }
    }
}

private struct SwitchTile: View {
    let title: String
    let value: String
    let symbol: String
    let color: Color

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            SymbolTile(symbol: symbol, color: color, size: 28)
            Spacer(minLength: 0)
            VStack(alignment: .trailing, spacing: 0) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                Text(value).font(.caption.weight(.semibold))
            }
            .lineLimit(1)
        }
        .panelBackground(height: MenuBarMetrics.tile)
    }
}
