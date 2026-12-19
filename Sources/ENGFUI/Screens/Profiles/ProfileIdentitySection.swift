import SwiftUI
import ENGFCore

struct ProfileIdentitySection: View {
    @Environment(AppModel.self) private var model
    let profile: Profile
    @Binding var renameRequest: UUID?
    @State private var showsIconPicker = false
    @State private var previewsImpact = false

    var body: some View {
        Section {
            CommittedTextField("Name", value: profile.name, prompt: "Profile name", requestFocus: focusRequest) { name in
                model.editProfile(profile.id) { $0.name = name }
            }
            LabeledContent("Icon") { iconButton }
            if !profile.isFallback {
                MachineScopeToggle(machineID: profile.machineID) { id in model.editProfile(profile.id) { $0.machineID = id } }
            }
            status
        }
    }

    private var focusRequest: Binding<Bool> {
        Binding(get: { renameRequest == profile.id }, set: { if !$0 { renameRequest = nil } })
    }

    private var iconButton: some View {
        Button { showsIconPicker = true } label: {
            HStack(spacing: Theme.Spacing.s) {
                ProfileIconTile(symbol: profile.symbolName, size: 26)
                Image(systemName: "chevron.up.chevron.down").font(.caption2).foregroundStyle(.secondary)
            }
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Icon, \(ProfileAppearance.option(for: profile.symbolName)?.title ?? profile.symbolName)")
        .popover(isPresented: $showsIconPicker, arrowEdge: .bottom) {
            ProfileIconGrid(chosen: profile.symbolName) { symbol in
                model.editProfile(profile.id) { $0.symbolName = symbol }
                showsIconPicker = false
            }
        }
    }

    private var status: some View {
        let isActive = profile.id == model.activeProfileID
        let isHere = model.isHere(profile.machineID)
        return LabeledContent("Status") {
            if isActive {
                Label("Active", systemImage: "checkmark.circle.fill").foregroundStyle(Theme.allowed)
            } else {
                HStack {
                    Button("Preview Impact") { previewsImpact = true }
                        .disabled(!isHere)
                        .help("Show which connections of the last \(ImpactPreview.days) days this profile would decide differently")
                    Button("Activate") { model.switchProfile(profile.id, by: .user) }
                        .disabled(!isHere)
                }
                .sheet(isPresented: $previewsImpact) {
                    ImpactPreviewSheet(title: "Impact of switching to \(profile.name)") { await model.previewImpact(ofSwitchingTo: profile) }
                }
            }
        }
        .infoHelp(isActive ? "This profile is in use now" : "Activate this profile",
                  more: "Activating a profile applies its rule groups, blocklists and operating mode.")
    }
}

private struct ProfileIconGrid: View {
    let chosen: String
    let choose: (String) -> Void

    private static let columns = Array(repeating: GridItem(.fixed(44), spacing: Theme.Spacing.s), count: 4)

    var body: some View {
        LazyVGrid(columns: Self.columns, spacing: Theme.Spacing.s) {
            ForEach(ProfileAppearance.options) { option in
                let isChosen = option.symbol == chosen
                Button { choose(option.symbol) } label: {
                    ProfileIconTile(symbol: option.symbol, size: 36)
                        .padding(Theme.Spacing.xs)
                        .overlay {
                            if isChosen {
                                RoundedRectangle(cornerRadius: Theme.Radius.control, style: .continuous).strokeBorder(Theme.accent, lineWidth: 2)
                            }
                        }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(option.title)
                .accessibilityAddTraits(isChosen ? .isSelected : [])
                .help(option.title)
            }
        }
        .padding(Theme.Spacing.m)
    }
}
