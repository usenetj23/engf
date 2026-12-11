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
    @State private var pendingRestore: SettingsBackup?
    @State private var restoreProblem: String?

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
        .frame(width: 600, height: 520)
        .confirmationDialog("Restore this backup?", isPresented: Binding(get: { pendingRestore != nil }, set: { if !$0 { pendingRestore = nil } }),
                            titleVisibility: .visible, presenting: pendingRestore) { backup in
            Button("Restore and Restart eNGF") { restore(backup) }
            Button("Cancel", role: .cancel) { pendingRestore = nil }
        } message: { backup in
            Text("It was made on \(backup.createdAt.formatted(date: .abbreviated, time: .shortened)) and holds \(backup.rules.count) rules and \(backup.blocklists.count) blocklists.")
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
                                             topToBottom: model.isFreshInstall ? topToBottom : nil))
        dismiss()
    }

    private func header(_ symbol: String, _ title: String, _ detail: String) -> some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            Image(systemName: symbol).font(.title).foregroundStyle(.tint).frame(width: 40)
            VStack(alignment: .leading, spacing: 4) {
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
                   "Restore a backup made in Settings, Data, Back Up. Rules, profiles, blocklists and settings come along. Or continue to start fresh.")
            Button("Restore a Backup…", action: chooseBackup)
            if let restoreProblem { Text(restoreProblem).foregroundStyle(.red) }
        }
    }

    private func chooseBackup() {
        let panel = NSOpenPanel()
        panel.title = "Restore a Backup"
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            pendingRestore = try SettingsBackup.decode(Data(contentsOf: url, options: .mappedIfSafe))
            restoreProblem = nil
        } catch {
            restoreProblem = error.localizedDescription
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
        }
    }

    private func option(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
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
                    }
                    ForEach(FirstRunAnswers.offeredLists, id: \.url) { list in
                        Toggle(list.name, isOn: Binding(
                            get: { listURLs.contains(list.url) },
                            set: { on in if on { listURLs.insert(list.url) } else { listURLs.remove(list.url) } }))
                    }
                }
                if model.canDownloadCityDatabase && !model.hasDownloadedCityDatabase {
                    Section("Map") {
                        Toggle("Download city locations from DB-IP", isOn: $cityLocations)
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
