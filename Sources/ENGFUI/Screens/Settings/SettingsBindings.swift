import SwiftUI
import ENGFCore

struct SettingsNotice: Identifiable, Hashable {
    var id = UUID()
    var title: String
    var message: String
}

extension SettingsNotice {
    static func failure(_ title: String, _ work: () throws -> Void) -> SettingsNotice? {
        do {
            try work()
            return nil
        } catch {
            return SettingsNotice(title: title, message: error.localizedDescription)
        }
    }
}

extension View {
    func settingsNotice(_ notice: Binding<SettingsNotice?>) -> some View {
        let isShown = Binding(get: { notice.wrappedValue != nil }, set: { shown in if !shown { notice.wrappedValue = nil } })
        return alert(notice.wrappedValue?.title ?? "", isPresented: isShown, presenting: notice.wrappedValue) { _ in
            Button(tr("OK"), role: .cancel) {}
        } message: { shown in
            Text(shown.message)
        }
    }
}

extension AppModel {
    func setting<V>(_ keyPath: WritableKeyPath<AppSettings, V>) -> Binding<V> {
        Binding(get: { self.settings[keyPath: keyPath] }, set: { v in self.updateSettingsFromWindow { $0[keyPath: keyPath] = v } })
    }

    @discardableResult
    func updateSettingsFromWindow(_ change: (inout AppSettings) -> Void) -> Bool {
        guard inputGuard.allowsAction else { return false }
        updateSettings(by: .user, change)
        return true
    }
}
