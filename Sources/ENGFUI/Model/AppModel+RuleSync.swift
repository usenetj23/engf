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
    var isEmpty: Bool { added.isEmpty && changed.isEmpty && addedProfiles.isEmpty && !changesSettings }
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
        guard !settings.ruleSyncFolders.isEmpty else { return }
        ruleSyncTask = Task { [weak self] in
            guard (try? await Task.sleep(for: Self.syncDelay)) != nil else { return }
            await self?.writeRuleSyncFiles()
        }
    }

    func writeRuleSyncFiles() async {
        let folders = settings.ruleSyncFolders, id = settings.ruleSyncID
        guard isLoaded, !folders.isEmpty, !id.isEmpty else { return }
        let name = RuleSync.fileName(machine: Host.current().localizedName ?? "Mac", id: id)
        do {
            var archive = try RulesArchive.decode(exportRulesJSON(withStatistics: false))
            archive.appVersion = Self.appVersion
            if settings.ruleSyncIncludesSettings {
                archive.profiles = profiles
                archive.settings = settings.keepingLocal(from: AppSettings())
            }
            let data = try archive.encoded()
            try await Task.detached(priority: .utility) {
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
        let peers = await Task.detached(priority: .userInitiated) {
            folders.flatMap { RuleSync.peers(in: URL(fileURLWithPath: $0), ownID: id) }
        }.value
        let newest = Dictionary(peers.map { ($0.name, $0) }, uniquingKeysWith: { $0.modified > $1.modified ? $0 : $1 })
        return newest.values.sorted { $0.name < $1.name }.compactMap { peer in
            guard RuleSync.isCompatible(theirs: peer.archive.appVersion, mine: Self.appVersion) else {
                let theirs = peer.archive.appVersion.map { "eNGF \($0)" } ?? "an older eNGF"
                return SyncOffer(name: peer.name, modified: peer.modified, added: [], changed: [], archive: peer.archive,
                                 problem: "Written by \(theirs), this Mac has \(Self.appVersion). Update both to the same version.")
            }
            let (added, changed) = RuleSync.differences(theirs: peer.archive.rules, mine: mine, now: clock())
            var offer = SyncOffer(name: peer.name, modified: peer.modified, added: added, changed: changed, archive: peer.archive)
            if withSettings {
                let known = Set(profiles.map(\.id))
                offer.addedProfiles = (peer.archive.profiles ?? []).filter { !known.contains($0.id) }
                offer.changesSettings = peer.archive.settings.map { $0.keepingLocal(from: settings) != settings } ?? false
            }
            return offer.isEmpty ? nil : offer
        }
    }

    func applySyncOffer(_ offer: SyncOffer) {
        guard permitsChange(by: .user), offer.problem == nil else { return }
        var archive = offer.archive
        archive.rules = offer.added
        do { try importRules(from: archive.encoded(), mode: .merge) }
        catch { fail("Can’t apply the rules", error.localizedDescription); return }
        addMissingSchedules(offer.archive.schedules ?? [])
        applySetup(of: offer)
        updateRules(offer.changed.compactMap { theirs in
            guard let local = rule(id: theirs.id) else { return nil }
            var updated = theirs
            updated.groupID = local.groupID
            updated.sortOrder = local.sortOrder
            updated.createdAt = local.createdAt
            updated.matchCount = local.matchCount
            updated.lastMatchedAt = local.lastMatchedAt
            return updated
        })
    }

    private func applySetup(of offer: SyncOffer) {
        guard settings.ruleSyncIncludesSettings else { return }
        let theirGroups = Dictionary(offer.archive.groups.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        for var profile in offer.addedProfiles {
            profile.enabledGroupIDs = Set(profile.enabledGroupIDs.compactMap { id in
                groups.first { $0.id == id || $0.name == theirGroups[id] }?.id
            })
            profile.enabledBlocklistIDs = profile.enabledBlocklistIDs.filter { id in blocklists.contains { $0.id == id } }
            profile.isFallback = false
            profile.sortOrder = (profiles.map(\.sortOrder).max() ?? -1) + 1
            profiles.append(profile)
            persist(.profiles([profile]))
        }
        if offer.changesSettings, let theirs = offer.archive.settings {
            updateSettings(by: .user) { $0 = theirs.keepingLocal(from: $0) }
        }
    }
}
