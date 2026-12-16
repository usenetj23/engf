import SwiftUI
import LocalAuthentication
import ENGFCore

struct SettingsScreen: View {
    @Environment(AppModel.self) private var model
    @AppStorage("settings.tab") private var tab: SettingsTab = .general
    @State private var notice: SettingsNotice?
    @State private var search = ""
    @State private var target: SettingsSearch.Entry?

    private var locked: Bool { model.isSettingsLocked }

    var body: some View {
        TabView(selection: $tab) {
            Tab(SettingsTab.general.title, systemImage: SettingsTab.general.symbolName, value: .general) { SettingsPage(tab: .general, target: $target) { GeneralSettings() } }
            Tab(SettingsTab.protection.title, systemImage: SettingsTab.protection.symbolName, value: .protection) { SettingsPage(tab: .protection, target: $target) { ProtectionSettings() } }
            Tab(SettingsTab.alerts.title, systemImage: SettingsTab.alerts.symbolName, value: .alerts) { SettingsPage(tab: .alerts, target: $target) { AlertsSettings() } }
            Tab(SettingsTab.intelligence.title, systemImage: SettingsTab.intelligence.symbolName, value: .intelligence) { SettingsPage(tab: .intelligence, target: $target) { IntelligenceSettings() } }
            Tab(SettingsTab.locations.title, systemImage: SettingsTab.locations.symbolName, value: .locations) { SettingsPage(tab: .locations, target: $target) { LocationsSettings() } }
            Tab(SettingsTab.data.title, systemImage: SettingsTab.data.symbolName, value: .data) { SettingsPage(tab: .data, target: $target) { DataSettings() } }
            Tab(SettingsTab.permissions.title, systemImage: SettingsTab.permissions.symbolName, value: .permissions) { SettingsPage(tab: .permissions, target: $target) { PermissionsSettings() } }
            Tab(SettingsTab.diagnostics.title, systemImage: SettingsTab.diagnostics.symbolName, value: .diagnostics) { SettingsPage(tab: .diagnostics, target: $target) { DiagnosticsSettings() } }
        }
        .overlay {
            if !search.trimmingCharacters(in: .whitespaces).isEmpty {
                SettingsSearchResults(query: search) { entry in
                    tab = entry.tab
                    target = entry
                    search = ""
                }
            }
        }
        .searchable(text: $search, placement: .toolbar, prompt: "Search Settings")
        .onChange(of: model.settingsSectionRequest, initial: true) {
            guard let section = model.settingsSectionRequest else { return }
            model.settingsSectionRequest = nil
            guard let entry = SettingsSearch.index.first(where: { $0.kind == .section && $0.section == section }) else { return }
            tab = entry.tab
            target = entry
        }
        .allowsHitTesting(!locked)
        .disabled(locked)
        .overlay { lockOverlay }
        .safeAreaInset(edge: .top, spacing: 0) { RevertWindowBanner() }
        .onAppear { if model.locksWithSettingsWindow { model.lockSettings() } }
        .onDisappear { if model.locksWithSettingsWindow { model.lockSettings() } }
        .settingsNotice($notice)
    }


    private var lockOverlay: some View {
        ZStack {
            if locked {
                Rectangle().fill(.regularMaterial).ignoresSafeArea()
                VStack(spacing: Theme.Spacing.m) {
                    Image(systemName: "lock.fill").font(.system(size: 34))
                    Text("Settings are locked").font(.title3.weight(.semibold))
                    Text("Verify with Touch ID or your password to make changes.")
                        .font(.callout).foregroundStyle(.secondary)
                    Button("Unlock…") { unlock() }
                        .buttonStyle(.borderedProminent)
                }
                .padding(Theme.Spacing.xl)
            }
        }
        .animation(.easeInOut(duration: 0.15), value: locked)
    }

    private func unlock() {
        SettingsUnlock.request(model) { notice = $0 }
    }
}

enum SettingsTab: String, CaseIterable, Hashable {
    case general, protection, alerts, intelligence, locations, data, permissions, diagnostics

    var title: String {
        switch self {
        case .general: "General"
        case .protection: "Protection"
        case .alerts: "Alerts"
        case .intelligence: "Intelligence"
        case .locations: "Locations"
        case .data: "Privacy & Data"
        case .permissions: "Permissions"
        case .diagnostics: "Diagnostics"
        }
    }

    var symbolName: String {
        switch self {
        case .general: "gearshape"
        case .protection: "shield.lefthalf.filled"
        case .alerts: "bell.badge"
        case .intelligence: "brain"
        case .locations: "globe.americas"
        case .data: "hand.raised"
        case .permissions: "lock.shield"
        case .diagnostics: "stethoscope"
        }
    }
}

enum SettingsUnlock {
    @MainActor static func request(_ model: AppModel, report: @escaping @MainActor (SettingsNotice) -> Void) {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) else {
            report(SettingsNotice(title: "Authentication unavailable",
                                  message: error?.localizedDescription ?? "This Mac cannot verify your identity right now."))
            return
        }
        Task {
            do {
                try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Unlock eNGF settings")
                model.unlockSettings()
            } catch {
                let cancelled: Set<LAError.Code> = [.userCancel, .appCancel, .systemCancel]
                if let code = (error as? LAError)?.code, cancelled.contains(code) {} else {
                    model.recordFailedUnlock(reason: error.localizedDescription)
                }
                report(SettingsNotice(title: "Unlock failed", message: error.localizedDescription))
            }
        }
    }
}

struct SettingsNotice: Identifiable, Hashable {
    var id = UUID()
    var title: String
    var message: String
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

extension View {
    func settingsNotice(_ notice: Binding<SettingsNotice?>) -> some View {
        alert(notice.wrappedValue?.title ?? "", isPresented: Binding(get: { notice.wrappedValue != nil }, set: { if !$0 { notice.wrappedValue = nil } }),
              presenting: notice.wrappedValue) { _ in
            Button("OK", role: .cancel) {}
        } message: { Text($0.message) }
    }
}

#Preview("Settings") { SettingsScreen().environment(AppModel.preview).frame(width: 640, height: 560) }
