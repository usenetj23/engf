import SwiftUI

struct LockedContentView: View {
    @Environment(AppModel.self) private var model
    @State private var notice: SettingsNotice?

    var body: some View {
        ContentUnavailableView {
            Label(tr("eNGF is Locked"), systemImage: "lock.fill")
        } actions: {
            Button(tr("Unlock…")) { SettingsUnlock.request(model) { notice = $0 } }
                .keyboardShortcut(.defaultAction)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .settingsNotice($notice)
    }
}

extension View {
    func hiddenWhileLocked() -> some View { modifier(HiddenWhileLocked()) }
}

private struct HiddenWhileLocked: ViewModifier {
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View {
        if model.isContentHidden { LockedContentView() } else { content }
    }
}
