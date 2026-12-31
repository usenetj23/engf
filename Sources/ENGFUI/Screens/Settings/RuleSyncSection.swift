import SwiftUI
import AppKit
import ENGFCore

struct RuleSyncSection: View {
    @Environment(AppModel.self) private var model
    @State private var offers: [SyncOffer] = []
    @State private var reviewing: SyncOffer?
    @State private var newCards: [SyncCard] = []
    @State private var confirming: SyncCard?

    var body: some View {
        Section(model.syncOfferCount == 0 ? tr("Sync") : tr("Sync, \(model.syncOfferCount) waiting")) {
            ForEach(model.settings.ruleSyncFolders, id: \.self) { path in
                LabeledContent {
                    Button(tr("Remove")) { model.removeSyncFolder(path) }
                        .help(tr("Stop syncing with this folder"))
                } label: {
                    Text(path).lineLimit(1).truncationMode(.middle)
                }
                .help(tr("A folder shared with other Macs. eNGF writes your rules and groups there and reads what other Macs wrote. The setting applies to this Mac only. Whatever carries the folder (such as iCloud Drive) moves it between Macs."))
            }
            HStack {
                Button(tr("Add Folder…"), action: chooseFolder)
                    .help(tr("Choose a folder shared with other Macs. eNGF writes your rules and groups there, and whatever carries the folder (such as iCloud Drive) carries them. Rules from another Mac are applied only after you review them."))
                if !model.settings.ruleSyncFolders.isEmpty {
                    Button(tr("Check Now")) { Task { await refresh() } }
                        .help(tr("Look for changes the other Macs have written"))
                }
            }
            if !model.settings.ruleSyncFolders.isEmpty {
                Picker(tr("Share"), selection: model.setting(\.ruleSyncIncludesSettings)) {
                    Text(tr("Rules only")).tag(false)
                    Text(tr("Rules, profiles and settings")).tag(true)
                }
                    .infoHelp(tr("Whether the file written for other Macs holds only rules, or profiles and settings too, and whether theirs are offered to you."), more: tr("Rules only shares your rules and groups. Rules, profiles and settings also shares profiles and settings, and offers you those of other Macs. Whatever another Mac offers is applied only after you review it."))
            }
            if !model.settings.ruleSyncFolders.isEmpty { sealedRows }
            if let problem = model.ruleSyncProblem { Text(problem).foregroundStyle(Theme.problem) }
            ForEach(offers) { offer in
                LabeledContent {
                    if offer.problem == nil {
                        Button(tr("Review…")) { reviewing = offer }
                            .help(tr("Look at the changes and choose what to apply"))
                    }
                } label: {
                    Text(offer.name)
                    if let problem = offer.problem {
                        Text(problem).foregroundStyle(Theme.problem)
                    } else {
                        Text(summary(offer))
                    }
                }
                .help(tr("What another Mac wrote to the folder and how it differs from your setup. Nothing is applied until you review it and press Apply."))
            }
        }
        .task(id: model.settings.ruleSyncFolders) { await refresh() }
        .onChange(of: model.settings.ruleSyncIncludesSettings) { Task { await refresh() } }
        .onChange(of: model.settings.ruleSyncSealed) { Task { await refresh() } }
        .onChange(of: model.settings.ruleSyncTrustedPeers) { Task { await refresh() } }
        .alert(confirming.map { tr("Trust \($0.name)?") } ?? tr("Trust this Mac?"), isPresented: Binding(get: { confirming != nil }, set: { if !$0 { confirming = nil } }),
               presenting: confirming) { card in
            Button(tr("Trust")) { model.trustSyncPeer(card) }
            Button(tr("Cancel"), role: .cancel) {}
        } message: { card in
            Text(tr("Trust only if Settings on \(card.name) shows the same code:\n\(card.fingerprint)"))
        }
        .sheet(item: $reviewing) { offer in
            SyncReviewSheet(offer: offer) { choice in
                switch choice {
                case .apply(let sections): model.applySyncOffer(offer, sections: sections)
                case .setAside: model.dismissSyncOffer(offer)
                case .cancel: break
                }
                reviewing = nil
                Task { await refresh() }
            }
        }
    }

    @ViewBuilder private var sealedRows: some View {
        Toggle(tr("Encrypt for trusted Macs"), isOn: Binding(get: { model.settings.ruleSyncSealed }, set: { model.setSealedSync($0, by: .window) }))
            .disabled(!model.canSealSync && !model.settings.ruleSyncSealed)
            .help(model.canSealSync
                  ? tr("Encrypt the file for the Macs you trust (ML-KEM with X25519) and sign it (ML-DSA). Files that are not encrypted, or signed by a Mac you do not trust, are not read. Needs macOS 26 on every Mac.")
                  : tr("Needs macOS 26 or later"))
        if model.settings.ruleSyncSealed {
            if let code = model.ownSyncFingerprint {
                LabeledContent(tr("This Mac")) { Text(code).monospaced().textSelection(.enabled) }
                    .help(tr("Compare this code with what the other Mac shows before you trust this Mac there"))
            }
            ForEach(model.settings.ruleSyncTrustedPeers) { card in
                LabeledContent {
                    Button(tr("Remove")) { model.removeSyncPeer(card.id) }
                        .help(tr("Stop encrypting for this Mac and stop reading its files"))
                } label: {
                    Text(card.name)
                    Text(card.fingerprint).monospaced()
                }
            }
            ForEach(newCards) { card in
                LabeledContent {
                    Button(tr("Trust…")) { confirming = card }
                        .help(tr("Compare the code with the one Settings shows on that Mac, then trust it"))
                } label: {
                    Text(model.settings.ruleSyncTrustedPeers.contains { $0.id == card.id } ? tr("\(card.name), new keys") : card.name)
                    Text(card.fingerprint).monospaced()
                }
            }
        }
    }

    private func summary(_ offer: SyncOffer) -> String {
        let parts = [tr("\(offer.added.count) new"), tr("\(offer.changed.count + offer.extendedLists.count) changed"),
                     offer.deletions.isEmpty ? nil : tr("\(offer.deletions.count) deleted there"),
                     offer.changedGroupCount == 0 ? nil : tr("\(offer.changedGroupCount) groups changed"),
                     offer.addedProfiles.isEmpty && offer.changedProfiles.isEmpty ? nil : tr("\(offer.addedProfiles.count + offer.changedProfiles.count) profiles"),
                     offer.changesSettings ? tr("settings") : nil,
                     offer.modified.formatted(.relative(presentation: .named))]
        return parts.compactMap(\.self).joined(separator: ", ")
    }

    private func refresh() async {
        await model.writeRuleSyncFiles()
        offers = await model.syncOffers()
        newCards = await model.untrustedSyncCards()
        await model.checkSyncOffers()
    }

    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.title = tr("Choose a Folder for Sync")
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        model.addSyncFolder(url)
    }
}

private struct SyncReviewSheet: View {
    @Environment(AppModel.self) private var model
    let offer: SyncOffer
    let finish: (Choice) -> Void

    @State private var sections: SyncSections

    enum Choice { case apply(SyncSections), setAside, cancel }

    init(offer: SyncOffer, finish: @escaping (Choice) -> Void) {
        self.offer = offer
        self.finish = finish
        _sections = State(initialValue: offer.defaultSections)
    }

    private func binding(_ section: SyncSections) -> Binding<Bool> {
        Binding(get: { sections.contains(section) },
                set: { if $0 { sections.insert(section) } else { sections.remove(section) } })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(tr("Rules from \(offer.name)")).font(.title2.weight(.semibold))
            List {
                if !offer.added.isEmpty || !offer.changed.isEmpty || !offer.extendedLists.isEmpty {
                    Section {
                        Toggle(tr("Apply new and changed rules"), isOn: binding(.rules))
                            .help(tr("Add the rules that are new here and replace the ones that changed there, with the groups and schedules they need that are missing here. On by default."))
                        ForEach(offer.added) { row($0) }
                        ForEach(offer.changed) { row($0) }
                        ForEach(offer.extendedLists) { list in
                            let known = Set(model.hostGroups.first { $0.id == list.id }?.entries ?? [])
                            Text(tr("\(list.name): also \(list.entries.filter { !known.contains($0) }.joined(separator: ", "))"))
                        }
                    }
                }
                if !offer.deletions.isEmpty {
                    Section {
                        Toggle(tr("Delete here what was deleted there"), isOn: binding(.deletions))
                            .help(tr("Delete from this Mac the rules that were deleted on the other Mac. On by default."))
                        ForEach(offer.deletions) { row($0) }
                    }
                }
                if offer.changedGroupCount > 0 {
                    Section {
                        Toggle(tr("Replace groups with the other Mac’s"), isOn: binding(.groups))
                            .help(tr("Replace the application, host and port groups both Macs have, whose contents differ, with the other Mac’s version. Groups have no date, so it is off by default."))
                        ForEach(offer.changedAppGroups) { Text(tr("\($0.name), \($0.members.count) applications")) }
                        ForEach(offer.changedHostGroups) { Text(tr("\($0.name), \($0.entries.count) entries")) }
                        ForEach(offer.changedPortGroups) { Text(tr("\($0.name), \($0.entries.count) entries")) }
                    }
                }
                if !offer.changedProfiles.isEmpty || !offer.addedProfiles.isEmpty || offer.changesSettings {
                    Section {
                        Toggle(tr("Apply profiles and settings"), isOn: binding(.setup))
                            .help(tr("Add the other Mac’s new profiles, update the ones that changed and take over the settings it shares. Off by default when it would change an existing profile or your settings."))
                        ForEach(offer.addedProfiles) { profile in
                            LabeledContent {
                                Text(profile.syncOfferSummary)
                                    .foregroundStyle(offer.profilesToCheck.contains(profile.id) ? Theme.attention : .secondary)
                            } label: {
                                Text(tr("\(profile.title), new"))
                            }
                            .help(tr("A profile the other Mac offers, with its mode, when it switches on and its resolvers"))
                        }
                        ForEach(offer.changedProfiles) { profile in
                            LabeledContent(profile.title) {
                                Text(profile.syncOfferSummary)
                                    .foregroundStyle(offer.profilesToCheck.contains(profile.id) ? Theme.attention : .secondary)
                            }
                            .help(tr("The profile as it would be here, with its mode, when it switches on and its resolvers"))
                        }
                        ForEach(offer.profileGroupChanges, id: \.profile) { change in
                            if !change.turnsOn.isEmpty { Text(tr("\(change.profile) turns on \(change.turnsOn.joined(separator: ", "))")) }
                            if !change.turnsOff.isEmpty { Text(tr("\(change.profile) turns off \(change.turnsOff.joined(separator: ", "))")) }
                        }
                        if offer.changesSettings {
                            Text(tr("Settings"))
                            ForEach(offer.loweredBySettings, id: \.self) { Text(tr("Settings: \($0)")).foregroundStyle(Theme.attention) }
                        }
                    }
                }
            }
            HStack {
                Spacer()
                Button(tr("Cancel")) { finish(.cancel) }.keyboardShortcut(.cancelAction)
                Button(tr("Set Aside")) { finish(.setAside) }
                    .help(tr("Apply nothing and stop offering this content until the other Mac’s file says something else"))
                Button(tr("Apply")) { finish(.apply(sections)) }.disabled(sections.isEmpty)
                    .help(tr("Apply the parts ticked above. Settings must not be locked. Nothing else is changed."))
            }
        }
        .padding(Theme.Spacing.l)
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 460)
    }

    private static func actionTitle(_ action: RuleAction) -> String {
        switch action {
        case .allow: tr("Allow")
        case .deny: tr("Deny##rule")
        case .ask: tr("Ask")
        case .pass: tr("Continue")
        }
    }

    private static func scheduledTitle(_ action: RuleAction) -> String {
        switch action {
        case .allow: tr("allow on a schedule")
        case .deny: tr("deny on a schedule")
        case .ask: tr("ask on a schedule")
        case .pass: tr("continue on a schedule")
        }
    }

    private func row(_ rule: Rule) -> some View {
        LabeledContent {
            Text([Self.actionTitle(rule.action), rule.isPriority ? tr("priority") : nil, rule.isEnabled ? nil : tr("off"),
                  rule.extras?.isEmpty == false ? tr("extra actions") : nil,
                  rule.scheduledAction.map(Self.scheduledTitle) ?? (rule.scheduleID != nil ? tr("scheduled") : nil)]
                .compactMap(\.self).joined(separator: ", "))
                .foregroundStyle(rule.action == .allow ? Theme.attention : .secondary)
        } label: {
            Text(RuleSentence.make(rule, appGroups: offer.archive.appGroups + model.appGroups, routeText: model.routeText))
        }
        .help(tr("A rule the other Mac offers, described in full, with how it is set up there"))
    }
}

extension Profile {
    var syncOfferSummary: String {
        var parts: [String] = [mode.longTitle]
        if autoSwitch {
            if !wifiNetworks.isEmpty { parts.append(tr("Wi-Fi \(wifiNetworks.map { tr("“\($0)”") }.joined(separator: ", "))")) }
            if activatesOnEthernet { parts.append(tr("Ethernet")) }
            if activatesOnHotspot == true { parts.append(tr("Hotspot")) }
            if activatesWithVPN == true { parts.append(tr("With VPN")) }
            if activatesWithoutVPN == true { parts.append(tr("Without VPN")) }
            if let bytes = dailyDataLimit { parts.append(tr("after \(Formatting.bytes(bytes)) a day")) }
            if scheduleID != nil && isSchedulePaused != true { parts.append(tr("on a schedule")) }
        }
        parts.append(incomingDefault == .deny ? tr("denies incoming") : tr("allows incoming"))
        parts.append(tr("\(enabledBlocklistIDs.count) blocklists"))
        if trustsLocalNetwork == true { parts.append(tr("trusts the local network")) }
        if let resolvers = dnsDomainResolvers, !resolvers.isEmpty {
            parts.append(tr("\(resolvers.count) domain resolvers"))
        }
        return parts.joined(separator: ", ")
    }
}
