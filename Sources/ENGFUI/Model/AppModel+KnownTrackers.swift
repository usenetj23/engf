import Foundation
import ENGFCore

extension AppModel {
    public var trackerList: Blocklist? {
        blocklists.first { $0.id == TrackerCatalog.listID }
    }

    public var hasTrackerList: Bool { trackerList != nil }

    public var isTrackerListBlocking: Bool {
        guard let list = trackerList else { return false }
        let inProfile = activeProfile.map { $0.enabledBlocklistIDs.contains(list.id) } ?? true
        return list.isEnabled && inProfile
    }

    public func setTrackerListEnabled(_ enabled: Bool) {
        guard let list = trackerList else {
            guard enabled, !trackerCatalog.isEmpty else { return }
            insertTrackerList()
            return pushConfiguration()
        }
        if enabled != list.isEnabled { toggleBlocklist(list.id) }
        guard enabled, let profile = activeProfile, !profile.enabledBlocklistIDs.contains(list.id) else { return }
        setBlocklist(list.id, enabled: true, in: profile.id)
    }

    public func acceptTrackerListOffer() { answerTrackerListOffer(blocking: true) }

    public func declineTrackerListOffer() { answerTrackerListOffer(blocking: false) }

    private func answerTrackerListOffer(blocking: Bool) {
        if blocking { setTrackerListEnabled(true) }
        trackerListOfferPending = false
        rememberTrackerListOffered()
    }

    private func rememberTrackerListOffered() { persist(.setting(StoreKey.trackerListOffered, "1")) }

    func insertTrackerList() {
        let top = blocklists.lazy.map(\.sortOrder).min() ?? 1
        let list = trackerCatalog.makeList(enabled: true, updatedAt: clock(), sortOrder: top - 1)
        blocklists.append(list)
        persist(.blocklist(list, withEntries: true))
        profiles = profiles.map { profile in
            var changed = profile
            changed.enabledBlocklistIDs.insert(list.id)
            persist(.profiles([changed]))
            return changed
        }
        rememberTrackerListOffered()
    }

    func refreshTrackerList() {
        guard !trackerCatalog.isEmpty, let index = blocklists.firstIndex(where: { $0.id == TrackerCatalog.listID }) else { return }
        var list = blocklists[index]
        let current = trackerCatalog.blocklistEntries
        let source = BlocklistSource.builtIn(version: trackerCatalog.version)
        if list.source == source && Set(list.entries) == Set(current) {
            if list.summary == TrackerCatalog.listSummary { return }
            list.summary = TrackerCatalog.listSummary
            blocklists[index] = list
            return persist(.blocklist(list, withEntries: false))
        }
        list.source = source
        list.name = TrackerCatalog.listName
        list.summary = TrackerCatalog.listSummary
        list.entries = BlocklistEntries(current)
        list.updatedAt = clock()
        blocklists[index] = list
        persist(.blocklist(list, withEntries: true))
        pushConfiguration()
    }
}
