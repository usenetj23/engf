import Foundation
import ENGFCore

extension AppModel {
    public func clearHistory() {
        cutHistory(nil)
        flows.removeAll(); dirtyFlowIDs.removeAll(); movedFlowIDs.removeAll(); connections = []; isTotalled = false
        forgetInDetectors(nil)
        ledger.removeAll()
        modelLinks.removeAll()
        flowTraffic.removeAll(); flowTrafficSince = nil; flowCountsSince = nil; accumulatedByFlow.removeAll(); accumulatedOpenings.removeAll(); accumulatedRefusals.removeAll()
        persist(.setting(StoreKey.flowTrafficSince, ""))
        persist(.setting(StoreKey.flowCountsSince, ""))
        tlsPosture.removeAll(); tlsPostureRevision &+= 1
        pendingLog.removeAll(); logRevision &+= 1
        pendingRuleMatches.removeAll(); pendingBlocklistMatches.removeAll()
        zeroBlockedToday()
        forgetRuleMatches()
        countsDue = true
        selectedConnectionID = nil
        persist(.clearHistory)
        countryWatch = CountryWatch()
        persistCountryWatch()
        listenerWatch = ListenerWatch()
        persistListenerWatch()
        industrialWatch = IndustrialWatch()
        persistIndustrialWatch()
        forgetNewApps()
        forgetCaptures()
        forgetOnlineFlaws()
        threatVerdicts = [:]
        threatIntelCache.forgetVerdicts()
        if let data = try? JSONEncoder().encode(threatIntelCache) {
            persist(.setting(StoreKey.threatIntelCache, String(decoding: data, as: UTF8.self)))
        }
    }

    func zeroBlockedToday() {
        for i in blocklists.indices where blocklists[i].blockedToday != 0 {
            blocklists[i].blockedToday = 0
            dirtyBlocklistIDs.insert(blocklists[i].id)
        }
    }

    func resetDailyCounters(now: Date) {
        let today = Int(Calendar.current.startOfDay(for: now).timeIntervalSince1970)
        guard today != blockedTodayStart else { return }
        blockedTodayStart = today
        zeroBlockedToday()
        persist(.setting(StoreKey.blockedTodayStart, String(today)))
    }

    func forgetInDetectors(_ ids: [String]?) {
        patternEngine.forgetConnections(ids)
        connectionRates.forgetConnections(ids)
        uploads.forgetConnections(ids)
    }

    public func removeFromHistory(_ removed: [Connection]) {
        let ids = Set(removed.map(\.id))
        guard !ids.isEmpty else { return }
        cutHistory(ids)
        for id in ids { flows[id] = nil; accumulatedByFlow[id] = nil; accumulatedOpenings[id] = nil; accumulatedRefusals[id] = nil }
        forgetInDetectors(Array(ids))
        flowTraffic.remove(ids: Array(ids))
        dirtyFlowIDs.subtract(ids)
        movedFlowIDs.subtract(ids)
        pendingLog.removeAll { ids.contains($0.connectionID) }
        logRevision &+= 1
        if let selected = selectedConnectionID, ids.contains(selected) { selectedConnectionID = nil }
        rebuildConnections()
        persist(.deleteHistory(removed))
    }
}
