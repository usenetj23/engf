import Foundation
import ENGFCore

struct SyncOffer: Identifiable, Equatable {
    var id: String { name }
    var name: String
    var modified: Date
    var added: [Rule]
    var changed: [Rule]
    var archive: RulesArchive
    var problem: String?
    var addedProfiles: [Profile] = []
    var changesSettings = false
    var loweredBySettings: [String] = []
    var deletions: [Rule] = []
    var changedAppGroups: [AppGroup] = []
    var changedHostGroups: [HostGroup] = []
    var extendedLists: [HostGroup] = []
    var changedPortGroups: [PortGroup] = []
    var changedProfiles: [Profile] = []
    var profilesToCheck: Set<UUID> = []
    var profileGroupChanges: [ProfileGroupChange] = []
    var digest = ""
    var changedGroupCount: Int { changedAppGroups.count + changedHostGroups.count + changedPortGroups.count }
    var isEmpty: Bool {
        added.isEmpty && changed.isEmpty && extendedLists.isEmpty && addedProfiles.isEmpty && !changesSettings && deletions.isEmpty
            && changedGroupCount == 0 && changedProfiles.isEmpty
    }
}

struct SyncSections: OptionSet {
    let rawValue: Int
    static let rules = SyncSections(rawValue: 1)
    static let deletions = SyncSections(rawValue: 2)
    static let groups = SyncSections(rawValue: 4)
    static let setup = SyncSections(rawValue: 8)
    static let all: SyncSections = [.rules, .deletions, .groups, .setup]
}

struct ProfileGroupChange: Equatable, Encodable {
    var profile: String
    var turnsOn: [String]
    var turnsOff: [String]
}

extension SyncOffer {
    var defaultSections: SyncSections {
        var sections: SyncSections = [.rules, .deletions]
        if changedGroupCount == 0 { sections.insert(.groups) }
        if changedProfiles.isEmpty && !changesSettings && !addedProfiles.contains(where: { profilesToCheck.contains($0.id) }) { sections.insert(.setup) }
        return sections
    }
}

extension AppModel {
    private static let syncDelay = Duration.seconds(5)

    static var appVersion: String { Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0" }

    func isHere(_ machineID: String?) -> Bool { machineID == nil || machineID == settings.ruleSyncID }

    func ensureInstallationID() {
        guard settings.ruleSyncID.isEmpty else { return }
        updateSettings { $0.ruleSyncID = UUID().uuidString.lowercased() }
    }

    func addSyncFolder(_ url: URL) {
        let path = url.standardizedFileURL.path
        guard !settings.ruleSyncFolders.contains(path) else { return }
        updateSettings(by: .user) {
            $0.ruleSyncFolders.append(path)
            if $0.ruleSyncID.isEmpty { $0.ruleSyncID = UUID().uuidString.lowercased() }
        }
        scheduleRuleSync()
    }

    func removeSyncFolder(_ path: String) {
        updateSettings(by: .user) { $0.ruleSyncFolders.removeAll { $0 == path } }
    }

    func scheduleRuleSync() {
        ruleSyncTask?.cancel()
        ruleSyncTask = nil
        guard !settings.ruleSyncFolders.isEmpty, !storeUnreadable, !persistenceClosed else { return }
        ruleSyncTask = Task { [weak self] in
            guard (try? await Task.sleep(for: Self.syncDelay)) != nil else { return }
            await self?.writeRuleSyncFiles()
        }
    }

    func writeRuleSyncFiles() async {
        let folders = settings.ruleSyncFolders, id = settings.ruleSyncID
        guard isLoaded, !storeUnreadable, !persistenceClosed, !folders.isEmpty, !id.isEmpty else { return }
        let name = RuleSync.fileName(machine: Host.current().localizedName ?? "Mac", id: id)
        clearSyncDeletions(for: rules.map(\.id))
        do {
            var archive = try RulesArchive.decode(exportRulesJSON(withStatistics: false))
            let own = newAppRuleIDs
            archive.rules.removeAll { own.contains($0.id) }
            if !archive.rules.contains(where: { $0.groupID == NewAppLedger.group.id }) { archive.groups.removeAll { $0.id == NewAppLedger.group.id } }
            let subscribed = subscribedRuleIDs, followed = Set(ruleSubscriptions.map(\.groupID))
            archive.rules.removeAll { subscribed.contains($0.id) }
            archive.groups.removeAll { group in followed.contains(group.id) && !archive.rules.contains { $0.groupID == group.id } }
            archive.appVersion = Self.appVersion
            archive.deletedRules = syncTombstones.isEmpty ? nil : RulesArchive.Tombstone.pruned(syncTombstones.filter { $0.isMerged != true }, now: clock())
            if settings.ruleSyncIncludesSettings {
                archive.profiles = profiles
                if damagedSettings.all.isEmpty { archive.settings = settings.forSharing }
            }
            let data = try archive.encoded()
            if settings.ruleSyncSealed {
                guard #available(macOS 26, *) else { throw SyncSeal.Failure.unreadable }
                try await writeSealedSyncFiles(archive, data: data, folders: folders, name: name)
                ruleSyncProblem = nil
                return
            }
            let cardName = SyncCard.fileName(machine: syncMachineName, id: id)
            try await Task.detached(priority: .utility) {
                AppModel.removeSealedFiles(folders: folders, name: name, cardName: cardName)
                var failure: (any Error)?
                for folder in folders {
                    do { try RuleSync.write(data, to: URL(fileURLWithPath: folder).appendingPathComponent(name)) }
                    catch { failure = error }
                }
                if let failure { throw failure }
            }.value
            ruleSyncProblem = nil
        } catch {
            ruleSyncProblem = error.localizedDescription
        }
    }

    func syncOffers() async -> [SyncOffer] {
        let folders = settings.ruleSyncFolders, id = settings.ruleSyncID, withSettings = settings.ruleSyncIncludesSettings
        guard !folders.isEmpty, let mine = try? RulesArchive.decode(exportRulesJSON()).rules else { return [] }
        var peers: [RuleSync.Peer] = []
        var sealedProblems: [String: String] = [:]
        if settings.ruleSyncSealed {
            guard #available(macOS 26, *) else { return [] }
            (peers, sealedProblems) = await sealedSyncPeers(folders: folders)
        } else {
            peers = await Task.detached(priority: .userInitiated) {
                folders.flatMap { RuleSync.peers(in: URL(fileURLWithPath: $0), ownID: id) }
            }.value
        }
        let problemOffers = sealedProblems.sorted { $0.key < $1.key }.map { name, problem in
            SyncOffer(name: name, modified: Date(), added: [], changed: [], archive: RulesArchive(groups: [], rules: []), problem: problem)
        }
        let newest = Dictionary(peers.map { ($0.name, $0) }, uniquingKeysWith: { $0.modified > $1.modified ? $0 : $1 })
        return problemOffers + newest.values.sorted { $0.name < $1.name }.compactMap { peer in
            guard RuleSync.isCompatible(theirs: peer.archive.appVersion, mine: Self.appVersion) else {
                let problem = peer.archive.appVersion.map { tr("Written by eNGF \($0), this Mac has \(Self.appVersion). Update both to the same version.") }
                    ?? tr("Written by an older eNGF, this Mac has \(Self.appVersion). Update both to the same version.")
                return SyncOffer(name: peer.name, modified: peer.modified, added: [], changed: [], archive: peer.archive,
                                 problem: problem)
            }
            let archive = peer.archive
            var offer = SyncOffer(name: peer.name, modified: peer.modified, added: [], changed: [], archive: archive)
            guard let found = comparison(with: archive, mine: mine).offer() else {
                offer.problem = tr("Some saved items could not be read")
                return offer
            }
            (offer.added, offer.changed) = (found.added.map { archive.rules[$0] }, found.changed.map { archive.rules[$0] })
            offer.deletions = found.deletions.map { mine[$0] }
            offer.changedAppGroups = found.appGroups.map { archive.appGroups[$0] }
            offer.extendedLists = found.blocked.map { $0.list(among: hostGroups) }
            offer.changedHostGroups = found.hostGroups.compactMap { archive.hostGroups?[$0] } + found.allowed.map { $0.list(among: hostGroups) }
            offer.changedPortGroups = found.portGroups.compactMap { archive.portGroups?[$0] }
            if withSettings {
                let theirs = archive.profiles ?? []
                offer.addedProfiles = found.profiles.filter(\.isNew).map { theirs[$0.place] }
                offer.changedProfiles = changedProfiles(found, in: archive)
                offer.profilesToCheck = Set(found.profiles.filter(\.needsLook).map { theirs[$0.place].id })
                offer.profileGroupChanges = offer.changedProfiles.compactMap(groupChange(of:))
                if let theirs = archive.settings, case let taken = theirs.synced(with: settings), taken != settings {
                    offer.changesSettings = true
                    offer.loweredBySettings = settings.loweredProtection(by: taken) + Self.deniesLeftOut(of: theirs, by: taken)
                }
            }
            guard !offer.isEmpty else { return nil }
            offer.digest = RuleSync.digest(OfferContent(offer))
            return syncDismissed[offer.name] == offer.digest ? nil : offer
        }
    }

    private func comparison(with archive: RulesArchive, mine: [Rule]) -> SyncComparison {
        var here = SyncComparison.Here(rules: mine)
        here.passing = rules.filter(\.lifetime.endsWithSession)
        (here.groups, here.appGroups, here.hostGroups, here.portGroups) = (groups, appGroups, hostGroups, portGroups)
        (here.profiles, here.listIDs) = (profiles, blocklists.map(\.id))
        here.subscriptions = ruleSubscriptions.map { .init(groupID: $0.groupID, listID: $0.listID) }
        here.deleted = syncTombstones
        return SyncComparison(here, theirs: archive, withProfiles: settings.ruleSyncIncludesSettings, installation: settings.ruleSyncID, now: clock())
    }

    func applySyncOffer(_ offer: SyncOffer, sections: SyncSections = .all) {
        guard permitsChange(by: .user), offer.problem == nil else { return }
        tagVersion(.sync, note: stored("Sync from \(offer.name)"))
        if sections.contains(.rules) {
            var archive = offer.archive
            archive.rules = offer.added
            do { try importRules(from: archive.encoded(), mode: .merge) }
            catch { fail(tr("Can’t apply the rules"), error.localizedDescription); return }
            for list in offer.extendedLists { updateHostGroup(list) }
        }
        if sections.contains(.setup) { applySetup(of: offer) }
        if sections.contains(.groups) {
            for group in offer.changedAppGroups { updateAppGroup(group) }
            for group in offer.changedHostGroups { updateHostGroup(group) }
            for group in offer.changedPortGroups { updatePortGroup(group) }
        }
        if sections.contains(.deletions), !offer.deletions.isEmpty { deleteRules(offer.deletions.map(\.id)) }
        guard sections.contains(.rules) else { return }
        updateRules(offer.changed.compactMap { theirs in
            guard let local = rule(id: theirs.id) else { return nil }
            var updated = theirs
            updated.groupID = local.groupID
            updated.sortOrder = local.sortOrder
            updated.createdAt = local.createdAt
            updated.matchCount = local.matchCount
            updated.lastMatchedAt = local.lastMatchedAt
            updated.isAutomaticBlock = theirs.isAutomaticBlock ?? local.isAutomaticBlock
            return updated
        })
        placeAboveAllowed((offer.added + offer.changed).map(\.id) + offer.extendedLists.map(\.id))
    }

    private func placeAboveAllowed(_ ids: [UUID]) {
        for id in ids {
            guard let order = evaluationOrder, let place = order.firstIndex(of: id), let rule = rule(id: id), rule.action == .deny else { continue }
            let hiding = RuleFolding.hiding(rule, among: rules, in: hostGroups)
            let own = section(id)
            guard let allow = order[..<place].first(where: { hiding.contains($0) && (own == nil || section($0) == own) }) else { continue }
            let other = section(allow)
            let above = other == own ? allow : order.first { section($0) == other } ?? allow
            _ = moveInOrder([id], before: above, separator: own)
        }
    }

    static let syncCheckInterval = Duration.seconds(600)

    func checkSyncOffers() async {
        guard isLoaded, !settings.ruleSyncFolders.isEmpty else { syncOfferCount = 0; return }
        let offers = await syncOffers().filter { $0.problem == nil }
        syncOfferCount = offers.count
        let fresh = offers.filter { announcedSyncOffers.insert($0.name + "|" + $0.digest).inserted }
        noticeSyncOffers(fresh.map(\.name))
    }

    func dismissSyncOffer(_ offer: SyncOffer) {
        syncDismissed[offer.name] = offer.digest
        persistSyncDismissed()
    }

    private func persistSyncDismissed() {
        guard let data = try? JSONEncoder().encode(syncDismissed), let json = String(data: data, encoding: .utf8) else { return }
        persist(.setting(StoreKey.syncDismissed, json))
    }

    func recordSyncDeletions(_ ids: some Collection<UUID>, merged: Set<UUID> = []) {
        guard !ids.isEmpty else { return }
        let now = clock()
        let deleted = Set(ids)
        let kept = syncTombstones.filter { !deleted.contains($0.id) }
        syncTombstones = RulesArchive.Tombstone.pruned(kept + deleted.map { RulesArchive.Tombstone(id: $0, at: now, isMerged: merged.contains($0) ? true : nil) }, now: now)
        persistSyncTombstones()
    }

    func clearSyncDeletions(for ids: some Collection<UUID>) {
        guard !syncTombstones.isEmpty else { return }
        let present = Set(ids)
        let remaining = syncTombstones.filter { !present.contains($0.id) }
        guard remaining.count != syncTombstones.count else { return }
        syncTombstones = remaining
        persistSyncTombstones()
    }

    private func persistSyncTombstones() {
        for (key, stones) in [(StoreKey.syncTombstones, syncTombstones.filter { $0.isMerged != true }),
                              (StoreKey.syncMergedRules, syncTombstones.filter { $0.isMerged == true })] {
            guard let data = try? JSONEncoder().encode(stones) else { continue }
            persist(.setting(key, String(decoding: data, as: UTF8.self)))
        }
    }

    private func changedProfiles(_ found: SyncComparison.Offer, in archive: RulesArchive) -> [Profile] {
        found.profiles.filter { !$0.isNew }.compactMap { offered in
            guard var profile = archive.profiles?[offered.place], let mine = profiles.first(where: { $0.id == profile.id }) else { return nil }
            (profile.sortOrder, profile.isFallback) = (mine.sortOrder, mine.isFallback)
            (profile.enabledGroupIDs, profile.enabledBlocklistIDs) = (offered.groups, offered.lists)
            return profile
        }
    }

    private func groupChange(of profile: Profile) -> ProfileGroupChange? {
        guard let mine = profiles.first(where: { $0.id == profile.id }) else { return nil }
        let name = { (id: UUID) in self.groups.first { $0.id == id }?.title ?? "" }
        let on = profile.enabledGroupIDs.subtracting(mine.enabledGroupIDs).map(name).filter { !$0.isEmpty }.sorted()
        let off = mine.enabledGroupIDs.subtracting(profile.enabledGroupIDs).map(name).filter { !$0.isEmpty }.sorted()
        return on.isEmpty && off.isEmpty ? nil : ProfileGroupChange(profile: profile.title, turnsOn: on, turnsOff: off)
    }

    private func applySetup(of offer: SyncOffer) {
        guard settings.ruleSyncIncludesSettings else { return }
        guard let found = comparison(with: offer.archive, mine: rules).offer() else {
            fail(tr("Can’t apply the rules"), tr("Some saved items could not be read"))
            return
        }
        let accepted = Set((offer.changedProfiles + offer.addedProfiles).map(\.id))
        for changed in changedProfiles(found, in: offer.archive) where accepted.contains(changed.id) { updateProfile(changed) }
        for added in found.profiles where added.isNew {
            guard var profile = offer.archive.profiles?[added.place], accepted.contains(profile.id) else { continue }
            (profile.enabledGroupIDs, profile.enabledBlocklistIDs) = (added.groups, added.lists)
            profile.isFallback = false
            profile.sortOrder = (profiles.map(\.sortOrder).max() ?? -1) + 1
            profiles.append(profile)
            persist(.profiles([profile]))
        }
        keepBlocksInEveryProfile()
        if offer.changesSettings, let theirs = offer.archive.settings {
            updateSettings(by: .user) { $0 = theirs.synced(with: $0) }
        }
    }
}

private struct OfferContent: Encodable {
    var added: [Rule], changed: [Rule], deletions: [UUID]
    var appGroups: [AppGroup], hostGroups: [HostGroup], portGroups: [PortGroup]
    var profiles: [Profile], newProfiles: [Profile], settings: Bool, groupChanges: [ProfileGroupChange]

    init(_ offer: SyncOffer) {
        added = offer.added; changed = offer.changed; deletions = offer.deletions.map(\.id)
        appGroups = offer.changedAppGroups; hostGroups = offer.changedHostGroups + offer.extendedLists; portGroups = offer.changedPortGroups
        profiles = offer.changedProfiles; newProfiles = offer.addedProfiles; settings = offer.changesSettings; groupChanges = offer.profileGroupChanges
    }
}
