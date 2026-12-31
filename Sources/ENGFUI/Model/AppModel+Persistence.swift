import Foundation
import ENGFCore

extension AppModel {
    func persist(_ op: PersistOp, confirming saved: SetupConfirmation? = nil) {
        let isBarrier = switch op { case .barrier, .refusedTried: true; default: false }
        guard !persistenceClosed || isBarrier else { return }
        if let key = op.settingKey, heldSettingKeys.contains(key) {
            guard key != StoreKey.appSettings, isLoaded else {
                log.notice("not saving \(key, privacy: .public): the saved value could not be read and is kept")
                return
            }
            heldSettingKeys.remove(key)
        }
        if isSavingRuleSet, op.isInRuleSet { return }
        persistence.yield(QueuedWrite(op: op, generation: historyGeneration, confirms: saved, number: numbered(op), isAgain: isSavingAgain))
        if op.changesSetup { noteVersionChange() }
    }

    static let ruleSetKeys: Set<String> = [
        StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules, StoreKey.ruleSeparators, StoreKey.separatorPlaces,
        StoreKey.evaluationOrder, StoreKey.savedEvaluationOrder, StoreKey.ruleSubscriptions,
    ]

    func savingRuleSet<T>(_ change: () throws -> T) rethrows -> T {
        guard !isSavingRuleSet else { return try change() }
        isSavingRuleSet = true
        let result: T
        do { result = try change() } catch { isSavingRuleSet = false; throw error }
        isSavingRuleSet = false
        persistRuleSet()
        return result
    }

    func persistRuleSet() {
        func text(_ value: (some Encodable)?) -> String { value.flatMap { try? JSONEncoder().encode($0) }.map { String(decoding: $0, as: UTF8.self) } ?? "" }
        let settings = [
            StoreKey.hostGroups: text(hostGroups), StoreKey.portGroups: text(portGroups), StoreKey.schedules: text(schedules),
            StoreKey.ruleSeparators: text(ruleSeparators), StoreKey.separatorPlaces: text(separatorPlaces),
            StoreKey.evaluationOrder: text(evaluationOrder), StoreKey.savedEvaluationOrder: text(savedOrder), StoreKey.ruleSubscriptions: text(ruleSubscriptions),
        ]
        let kinds = LiveSetup.Kind.allCases.filter { $0.settingKey.map { !heldSettingKeys.contains($0) } ?? true }
        persist(.replaceRules(RuleSetWrite(groups: groups, rules: rules, appGroups: appGroups, profiles: profiles,
                                           settings: settings.filter { !heldSettingKeys.contains($0.key) })),
                confirming: unwrittenSetup().map { SetupConfirmation(kinds: kinds, revision: $0.revision) })
    }

    func persistenceFailed(_ error: Error, keeping write: QueuedWrite? = nil) {
        log.error("persistence failed: \(String(describing: error), privacy: .public)")
        if let missing = error as? Store.SetupCopyMissing { return setupCopyMissing(missing, for: write?.op) }
        if let write, write.isAgain { return keepUnsaved(write, error) }
        if let write, let kind = write.op.retryKind {
            let failures = (writeFailures[kind] ?? 0) + 1
            writeFailures[kind] = failures
            let permanent = (error as? SQLiteError)?.isPermanent ?? false
            if !permanent, failures <= Self.retryLimit { keepForNextFlush(write) } else { keepUnsaved(write, error) }
        } else if let write {
            keepUnsaved(write, error)
        }
        lastError = ModelError(title: tr("Couldn’t save changes"), message: error.localizedDescription)
    }

    static let retryLimit = 5
    static let logRetryLimit = 10_000
    static let historyCutsKept = 32

    func cutHistory(_ ids: Set<String>?) {
        historyGeneration &+= 1
        historyCuts.append((historyGeneration, ids))
        if historyCuts.count > Self.historyCutsKept { historyCuts.removeFirst(historyCuts.count - Self.historyCutsKept) }
    }

    private func keepForNextFlush(_ write: QueuedWrite) {
        switch write.op {
        case .log(let entries):
            let cuts = historyCuts.filter { $0.generation > write.generation }
            let kept = entries.filter { entry in !cuts.contains { $0.ids?.contains(entry.connectionID) ?? true } }
            pendingLog = Array(kept.suffix(Self.logRetryLimit)) + pendingLog
        case .connections(let saved):
            dirtyFlowIDs.formUnion(saved.map(\.id).filter { flows[$0] != nil })
        case .traffic(let rows):
            ledger.markDirty(rows)
        case .flowTraffic(let rows):
            flowTraffic.markDirty(rows)
        case .rules(let saved):
            dirtyRuleIDs.formUnion(saved.map(\.id))
            countsDue = true
        case .rulesWithLists(let saved, let deleted, _):
            unsavedFold.changed.formUnion(saved.map(\.id))
            unsavedFold.deleted.formUnion(deleted)
        case .blocklist(let list, withEntries: false):
            dirtyBlocklistIDs.insert(list.id)
            countsDue = true
        default:
            break
        }
    }

    public func flushPersistence() async {
        await settleVerdicts()
        flushDirtyState(counters: true)
        saveUnsavedChanges()
        if groupWriteFailures <= Self.retryLimit { saveRefusedSetup() }
        await withCheckedContinuation { persist(.barrier($0)) }
        if refusedInFlight > 0 { await withCheckedContinuation { persist(.barrier($0)) } }
    }

    func flushDirtyState(counters: Bool = false) {
        flushLog()
        saveUnsavedFold()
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
