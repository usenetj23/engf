import SwiftUI
import LocalAuthentication
import ENGFCore

struct SettingsScreen: View {
    @Environment(AppModel.self) private var model
    @Environment(SettingsWindowSizer.self) private var sizer: SettingsWindowSizer?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage("settings.tab") private var tab: SettingsTab = .general
    @State private var notice: SettingsNotice?
    @State private var search = ""
    @FocusState private var isSearching: Bool
    @State private var target: SettingsSearch.Entry?

    private var locked: Bool { model.isSettingsLocked }

    var body: some View {
        TabView(selection: $tab) {
            ForEach(SettingsTab.allCases, id: \.self) { page in
                Tab(page.title, systemImage: page.symbolName, value: page) {
                    SettingsPage(tab: page, target: $target) { page.page }
                }
            }
        }
        .overlay {
            if !search.trimmingCharacters(in: .whitespaces).isEmpty {
                SettingsSearchResults(query: search) { entry in
                    tab = entry.tab
                    target = entry
                    endSearch()
                }
            }
        }
        .searchable(text: $search, placement: .toolbar, prompt: "Search Settings")
        .searchFocused($isSearching)
        .onChange(of: search) { old, new in if new.isEmpty, old.count > 1 { isSearching = false } }
        .onChange(of: tab, initial: true) { sizer?.select(tab) }
        .onChange(of: model.settingsSectionRequest, initial: true) {
            guard let section = model.settingsSectionRequest else { return }
            model.settingsSectionRequest = nil
            guard let entry = SettingsSearch.index.first(where: { $0.kind == .section && $0.section == section }) else { return }
            tab = entry.tab
            target = entry
            endSearch()
        }
        .allowsHitTesting(!locked)
        .disabled(locked)
        .overlay { lockOverlay }
        .safeAreaInset(edge: .top, spacing: 0) { RevertWindowBanner() }
        .onAppear { if model.locksWithSettingsWindow { model.lockSettings() } }
        .onDisappear { if model.locksWithSettingsWindow { model.lockSettings() } }
        .settingsNotice($notice)
    }

    private func endSearch() {
        search = ""
        isSearching = false
    }


    private var lockOverlay: some View {
        ZStack {
            if locked {
                Rectangle().fill(.regularMaterial).ignoresSafeArea()
                VStack(spacing: Theme.Spacing.m) {
                    Image(systemName: "lock.fill").font(.egHero)
                    Text("Settings are locked").font(.title3.weight(.semibold))
                    Text("Verify with Touch ID or your password to make changes.")
                        .font(.callout).foregroundStyle(.secondary)
                    Button("Unlock…") { unlock() }
                        .buttonStyle(.borderedProminent)
                }
                .padding(Theme.Spacing.xl)
            }
        }
        .animation(Motion.animation(.easeInOut(duration: 0.15), reduceMotion: reduceMotion), value: locked)
    }

    private func unlock() {
        SettingsUnlock.request(model) { notice = $0 }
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

#Preview("Settings") { SettingsScreen().environment(AppModel.preview).frame(width: 640, height: 560) }
