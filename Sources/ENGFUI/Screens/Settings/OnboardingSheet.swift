import SwiftUI
import AppKit
import UniformTypeIdentifiers
import ENGFCore

struct OnboardingSheet: View {
    enum Page: CaseIterable { case welcome, notice, restore, filter, connections, order, blocking, reputation, ai }

    static func pages(freshInstall: Bool) -> [Page] {
        Page.allCases.filter { freshInstall || ($0 != .order && $0 != .restore) }
    }

    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL

    @State var page = Page.welcome
    @State private var choice: NewConnectionChoice?
    @State private var blockTrackers = false
    @State private var listURLs: Set<String> = []
    @State private var cityLocations = false
    @State private var topToBottom = false
    @State private var allowInstalled = false
    @State private var pendingRestore: SettingsBackup?
    @State private var restoreProblem: String?
    @State private var keyedTask: KeyedBackupTask?
    @State private var pendingKeyed: KeyedBackup?

    private var pages: [Page] { Self.pages(freshInstall: model.isFreshInstall) }
    private var position: Int { pages.firstIndex(of: page) ?? 0 }

    private var selected: NewConnectionChoice {
        if let choice { return choice }
        if model.isFreshInstall { return .ask }
        return switch model.mode {
        case .alert: .ask
        case .silentAllow: .allow
        case .silentDeny: .deny
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            Group {
                switch page {
                case .welcome: welcome
                case .notice: notice
                case .restore: restore
                case .filter: filter
                case .connections: connections
                case .order: order
                case .blocking: blocking
                case .reputation: services("magnifyingglass.circle", "Check addresses with reputation services",
                                           "Optional. An address is sent to a provider when you ask about it, or by itself if you turn that on here.", .reputation)
                case .ai: services("sparkles", "Explain connections with AI",
                                   "Optional. Use Apple's model or your own server on this Mac, or a hosted service such as Claude.", .ai)
                }
            }
            .padding(Theme.Spacing.xl)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            Divider()
            footer.padding(Theme.Spacing.l)
        }
        .frame(width: Theme.Sheet.wide).frame(minHeight: 520)
        .onAppear { model.isOnboardingShown = true }
        .onDisappear { model.isOnboardingShown = false }
        .confirmationDialog("Restore this backup?", isPresented: Binding(get: { pendingRestore != nil }, set: { if !$0 { pendingRestore = nil } }),
                            titleVisibility: .visible, presenting: pendingRestore) { backup in
            Button("Restore and Restart eNGF") { restore(backup) }
            Button("Cancel", role: .cancel) { pendingRestore = nil }
        } message: { backup in
            Text("It was made on \(backup.createdAt.formatted(date: .abbreviated, time: .shortened)) and holds \(backup.rules.count) rules and \(backup.blocklists.count) blocklists."
                 + Self.opensUp(model.whatRestoreWeakens(backup, takingEverything: false), lead: "This also brings"))
        }
        .sheet(item: $keyedTask) { task in KeyedBackupSheet(task: task) { pendingKeyed = $0 } }
        .confirmationDialog("Restore this backup with keys?", isPresented: Binding(get: { pendingKeyed != nil }, set: { if !$0 { pendingKeyed = nil } }),
                            titleVisibility: .visible, presenting: pendingKeyed) { keyed in
            Button("Restore Everything") { restoreKeyed(keyed, takingEverything: true) }
            Button("Restore Without Services") { restoreKeyed(keyed, takingEverything: false) }
            Button("Cancel", role: .cancel) { pendingKeyed = nil }
        } message: { keyed in
            Text("It was made on \(keyed.backup.createdAt.formatted(date: .abbreviated, time: .shortened)) and holds \(keyed.backup.rules.count) rules, \(keyed.backup.blocklists.count) blocklists."
                 + (keyed.services.isEmpty ? "" : " Services: \(keyed.services.joined(separator: ", ")).")
                 + (keyed.feedKeys.isEmpty ? "" : " Blocklist keys: \(keyed.feedKeys.count).")
                 + Self.opensUp(model.whatRestoreWeakens(keyed.backup, takingEverything: true)))
        }
    }

    private var footer: some View {
        HStack {
            HStack(spacing: Theme.Spacing.s) {
                ForEach(pages, id: \.self) { item in
                    Circle().fill(item == page ? Color.accentColor : Color.secondary.opacity(0.35)).frame(width: 7, height: 7)
                }
            }
            .accessibilityElement()
            .accessibilityLabel("Step \(position + 1) of \(pages.count)")
            Spacer()
            if position > 0 {
                Button("Back") { page = pages[position - 1] }
            }
            Button(page == pages.last ? "Done" : page == .notice ? "I Understand" : "Continue") {
                if position + 1 < pages.count { page = pages[position + 1] } else { finish() }
            }
            .buttonStyle(.borderedProminent)
            .keyboardShortcut(.defaultAction)
        }
    }

    private func finish() {
        model.finishFirstRun(FirstRunAnswers(connections: selected, blockTrackers: blockTrackers,
                                             listURLs: listURLs, cityLocations: cityLocations,
                                             topToBottom: model.isFreshInstall ? topToBottom : nil,
                                             allowInstalled: model.isFreshInstall && allowInstalled))
        dismiss()
    }

    private func header(_ symbol: String, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            Image(systemName: symbol).font(.title).foregroundStyle(.tint).frame(width: 40)
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text(title).font(.title2.weight(.semibold))
                Text(detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
    }

    private var welcome: some View {
        VStack(spacing: Theme.Spacing.l) {
            Spacer()
            ENGFAppIcon(size: 112)
            Text("Meet eNGF").font(.largeTitle.weight(.bold))
            Text("eNGF shows every connection your applications make, and lets you decide which ones are allowed.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 420)
            Spacer()
        }
        .frame(maxWidth: .infinity)
    }

    private var notice: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.l) {
            header("exclamationmark.shield", LegalNotice.title, "Please read this before you start.")
            ScrollView { LegalNoticeText() }
        }
    }

    private var restore: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.l) {
            header("arrow.down.doc", "Set up from another Mac",
                   "Restore a backup made in Settings, Privacy & Data, Back Up or Back Up with Keys. Rules, profiles, blocklists and settings come along, and with keys also the services and their API keys. Or continue to start fresh.")
            Button("Restore a Backup…", action: chooseBackup)
            if let restoreProblem { Text(restoreProblem).foregroundStyle(Theme.problem) }
        }
    }

    private func chooseBackup() {
        let panel = NSOpenPanel()
        panel.title = "Restore a Backup"
        panel.allowedContentTypes = [.json, KeyedBackupTask.contentType]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        do {
            let data = try Data(contentsOf: url, options: .mappedIfSafe)
            restoreProblem = nil
            if KeyedBackupFile.isKeyedBackup(data) { keyedTask = .open(data); return }
            pendingRestore = try SettingsBackup.decode(data)
        } catch {
            restoreProblem = error.localizedDescription
        }
    }

    static func opensUp(_ items: [String], lead: String = "Restore Everything also brings") -> String {
        items.isEmpty ? "" : " \(lead): \(items.joined(separator: ", "))."
    }

    private func restoreKeyed(_ keyed: KeyedBackup, takingEverything: Bool) {
        pendingKeyed = nil
        Task {
            do {
                let refused = try await model.restoreKeyedBackup(keyed, takingEverything: takingEverything)
                guard model.persistenceClosed else { return }
                try Relaunch.now(noting: refused)
            } catch {
                restoreProblem = model.persistenceClosed ? "It is restored. Quit eNGF and open it again." : "Nothing was changed. \(error.localizedDescription)"
            }
        }
    }

    private func restore(_ backup: SettingsBackup) {
        pendingRestore = nil
        Task {
            do {
                try await model.restoreBackup(backup)
                guard model.persistenceClosed else { return }
                try Relaunch.now()
            } catch {
                restoreProblem = model.persistenceClosed ? "It is restored. Quit eNGF and open it again." : "Nothing was changed. \(error.localizedDescription)"
            }
        }
    }

    private var filter: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.l) {
            header("network.badge.shield.half.filled", "The network filter",
                   "To hold a connection until you decide, eNGF installs a network filter that you allow in System Settings.")
            HStack(spacing: Theme.Spacing.s) {
                LiveDot(isLive: model.status.isLive, color: model.status.isFiltering ? Theme.allowed : Theme.attention)
                Text(model.status.text)
            }
            .accessibilityElement(children: .combine)
            if !model.status.isFiltering {
                Button("Open System Settings") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") { openURL(url) }
                }
            }
        }
    }

    private var connections: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.l) {
            header("bell.badge", "When an application tries something new", "You can change this at any time from the menu bar.")
            Picker("New connections", selection: Binding(get: { selected }, set: { choice = $0 })) {
                ForEach(NewConnectionChoice.allCases, id: \.self) { item in
                    option(item.title, item.detail).tag(item)
                }
            }
            .pickerStyle(.radioGroup)
            .labelsHidden()
            .help("What happens to a connection no rule decides: ask you, allow it, deny it, or allow it for 3 days while eNGF records and then ask. Applied when you finish. Blocking and asking need the filter extension. Rules always apply first.")
            if model.isFreshInstall {
                Toggle("Allow applications already installed, as rules to review", isOn: $allowInstalled)
                    .help("Make an Allow rule for each application already installed, unapproved so that it waits in the review queue. Applied when you finish. Off by default.")
            }
        }
    }

    private var order: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.l) {
            header("list.number", "How rules are evaluated", "You can change this later on the Rules screen.")
            Picker("Rule evaluation", selection: $topToBottom) {
                option("By application", "The most specific matching rule decides, wherever it is in the list.").tag(false)
                option("Top to bottom", "The first matching rule from the top decides, as on a network firewall.").tag(true)
            }
            .pickerStyle(.radioGroup)
            .labelsHidden()
            .help("By application: the most specific matching rule decides, wherever it is in the list. Top to bottom: the first matching rule decides. Applied when you finish, and changeable later on the Rules screen. By application is the default.")
        }
    }

    private func option(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
            Text(title).font(.body.weight(.medium))
            Text(detail).font(.callout).foregroundStyle(.secondary)
        }
        .padding(.bottom, Theme.Spacing.m)
    }

    private func services(_ symbol: String, _ title: String, _ detail: String, _ part: IntelligenceSettings.Part) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.l) {
            header(symbol, title, detail)
            IntelligenceSettings(part: part)
                .scrollContentBackground(.hidden)
        }
        .id(page)
    }

    private var blocking: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.l) {
            header("shield.lefthalf.filled", "Block ads, trackers and malware",
                   "Lists you choose are downloaded and kept up to date. You can add more later.")
            Form {
                Section("Blocklists") {
                    if model.trackerListOfferPending {
                        Toggle("Known trackers (included with eNGF)", isOn: $blockTrackers)
                            .help("Block the known trackers list derived from Exodus Privacy, which ships inside eNGF and is not downloaded. Applied when you finish. Off by default.")
                    }
                    ForEach(FirstRunAnswers.offeredLists, id: \.url) { list in
                        Toggle(list.name, isOn: Binding(
                            get: { listURLs.contains(list.url) },
                            set: { on in if on { listURLs.insert(list.url) } else { listURLs.remove(list.url) } }))
                            .help("Subscribe to this blocklist when you finish. It is downloaded from \(URL(string: list.url)?.host() ?? "its own address") and kept up to date. Off by default.")
                    }
                }
                if model.canDownloadCityDatabase && !model.hasDownloadedCityDatabase {
                    Section("Map") {
                        Toggle("Download city locations from DB-IP", isOn: $cityLocations)
                            .help("Download the DB-IP City Lite database from download.db-ip.com when you finish, so locations show cities and not only countries. No addresses are sent. Off by default.")
                    }
                }
            }
            .formStyle(.grouped)
            .scrollContentBackground(.hidden)
        }
    }
}

private extension NewConnectionChoice {
    var title: String {
        switch self {
        case .learn: "Learn for 3 days, then ask me"
        case .ask: "Ask me from the start"
        case .allow: "Allow, and let me review later"
        case .deny: "Deny anything I have not allowed"
        }
    }

    var detail: String {
        switch self {
        case .learn: "Nothing new is blocked or asked while eNGF records. Then you choose what becomes a rule."
        case .ask: "Each new connection waits for your answer. Apple services and local network discovery are already allowed."
        case .allow: "Unknown connections are allowed and logged, so you can make rules later."
        case .deny: "Only connections with an allow rule get through."
        }
    }
}

#Preview("First run") {
    OnboardingSheet().environment(AppModel.preview)
}
