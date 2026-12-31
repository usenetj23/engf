import SwiftUI
import ENGFCore

struct ProfileDetailView: View {
    @Environment(AppModel.self) private var model
    let profileID: UUID
    @Binding var renameRequest: UUID?
    @State private var showsImporter = false

    var body: some View {
        if let profile = model.profiles.first(where: { $0.id == profileID }) {
            Form { sections(of: profile) }
                .formStyle(.grouped)
                .fileImporter(isPresented: $showsImporter, allowedContentTypes: [.text, .data]) {
                    model.importBlocklistFile($0, enablingIn: profile.id)
                }
                .modifier(FallbackOfferDialog())
        } else {
            ContentUnavailableView(tr("Profile Not Found"), systemImage: Route.profiles.symbolName)
        }
    }

    @ViewBuilder private func sections(of profile: Profile) -> some View {
        ProfileIdentitySection(profile: profile, renameRequest: $renameRequest)
        ProfileBehaviourSection(profile: profile)
        ProfileSwitchingSection(profile: profile)
        if model.settings.dnsProtectionEnabled { ProfileDNSSection(profile: profile) }
        ProfileFallbackSection(profile: profile)
        ProfileRuleGroupsSection(profile: profile)
        ProfileBlocklistsSection(profile: profile, showsImporter: $showsImporter)
    }
}

private struct FallbackOfferDialog: ViewModifier {
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View {
        let fallback = model.profiles.first(where: \.isFallback)?.name
        content.confirmationDialog(fallback.map { tr("Make “\($0)” stricter?") } ?? tr("Make “the fallback” stricter?"),
                                   isPresented: Binding(get: { model.networkFallbackOfferPending },
                                                        set: { if !$0 { model.answerFallbackOffer(makeStricter: false) } }),
                                   titleVisibility: .visible) {
            Button(tr("Discovery Only and Deny Incoming")) { model.answerFallbackOffer(makeStricter: true) }
            Button(tr("Leave as Is"), role: .cancel) { model.answerFallbackOffer(makeStricter: false) }
        } message: {
            Text(tr("A network no profile knows gets the fallback, and it trusts the local network."))
        }
    }
}

private extension AppModel {
    func importBlocklistFile(_ choice: Result<URL, any Error>, enablingIn profileID: UUID) {
        let url: URL
        switch choice {
        case .success(let chosen):
            url = chosen
        case .failure(let error):
            if (error as? CocoaError)?.code != .userCancelled {
                lastError = ModelError(title: tr("Couldn’t Open the File"), message: error.localizedDescription)
            }
            return
        }
        let isScoped = url.startAccessingSecurityScopedResource()
        Task {
            defer { if isScoped { url.stopAccessingSecurityScopedResource() } }
            do {
                setBlocklist(try await importBlocklist(url: url).id, enabled: true, in: profileID)
            } catch {
                lastError = ModelError(title: tr("Couldn’t Import “\(url.lastPathComponent)”"), message: error.localizedDescription)
            }
        }
    }
}

#Preview("Profile detail") {
    let model = AppModel.preview
    return ProfileDetailView(profileID: model.profiles.first?.id ?? UUID(), renameRequest: .constant(nil))
        .environment(model).frame(width: 560, height: 700)
}
