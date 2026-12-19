import Foundation
import ENGFCore

extension AppModel {
    func persist(_ op: PersistOp) {
        let isBarrier = if case .barrier = op { true } else { false }
        guard !persistenceClosed || isBarrier else { return }
        persistence.yield(op)
        if op.changesSetup { noteVersionChange() }
    }

    func persistenceFailed(_ error: Error) {
        log.error("persistence failed: \(String(describing: error), privacy: .public)")
        lastError = ModelError(title: "Couldn’t save changes", message: error.localizedDescription)
    }

    public func flushPersistence() async {
        await settleVerdicts()
        flushDirtyState(counters: true)
        await withCheckedContinuation { persist(.barrier($0)) }
    }

    func flushDirtyState(counters: Bool = false) {
        flushLog()
        applyMatchCounts()
        flushMarked(counters: counters || countsDue)
        flushLedgers()
    }

    private func flushLog() {
        guard !pendingLog.isEmpty else { return }
        persist(.log(pendingLog))
        pendingLog = []
        logRevision &+= 1
    }

    private func flushMarked(counters: Bool) {
        let flowIDs = counters ? dirtyFlowIDs.union(movedFlowIDs) : dirtyFlowIDs
        dirtyFlowIDs = []
        if counters { movedFlowIDs = [] } else { movedFlowIDs.subtract(flowIDs) }
        if !flowIDs.isEmpty { persist(.connections(flowIDs.compactMap { flows[$0] })) }
        guard counters else { return }
        countsDue = false
        let ruleIDs = dirtyRuleIDs, listIDs = dirtyBlocklistIDs
        dirtyRuleIDs = []
        dirtyBlocklistIDs = []
        if !ruleIDs.isEmpty { persist(.rules(rules.filter { ruleIDs.contains($0.id) })) }
        for list in blocklists where listIDs.contains(list.id) { persist(.blocklist(list, withEntries: false)) }
    }

    private func flushLedgers() {
        if ledger.hasDirtyRows {
            persist(.traffic(ledger.takeDirty()))
            let apps = ledger.takeChangedApps()
            if !apps.isEmpty { persist(.apps(apps)) }
        }
        if flowTraffic.hasDirtyRows { persist(.flowTraffic(flowTraffic.takeDirty())) }
        guard tlsPosture.hasDirtyRows else { return }
        persist(.tlsPosture(tlsPosture.takeDirty(), now: Date()))
        tlsPostureRevision &+= 1
    }
}
