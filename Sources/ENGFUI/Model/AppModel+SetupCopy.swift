import Foundation
import ENGFCore

extension AppModel {
    struct UnsavedList: Equatable {
        var entries = false, withoutKey = false
    }

    func copySetupBeforeWriting() async {
        do { try await store.copySetupBeforeWriting() } catch {
            log.error("no copy of the setup: \(String(describing: error), privacy: .public)")
            (setupCopyProblem, isSetupCopyMissing) = (error.localizedDescription, true)
        }
    }

    func setupCopyMissing(_ error: Store.SetupCopyMissing, for op: PersistOp?) {
        if !error.isWaiting || setupCopyProblem == nil { (setupCopyProblem, isSetupCopyMissing) = (error.localizedDescription, error.isAboutCopy) }
        if !error.isAboutCopy { groupWriteFailures += 1 }
        switch op {
        case .appGroups(let groups, let gone): unsavedAppGroupIDs.formUnion(groups.map(\.id) + gone)
        case .blocklist(let list, let withEntries): unsavedLists[list.id, default: .init()].entries = withEntries || unsavedLists[list.id]?.entries == true
        case .blocklistWithoutKey(let list): unsavedLists[list.id, default: .init()].withoutKey = true
        case .deleteBlocklist(let id): unsavedLists[id, default: .init()].entries = true
        case .ruleGroup(let write) where error.isRefused: unsavedGroupWrites.append(write)
        default: break
        }
        unsavedRuleIDs.formUnion(error.rules)
        unsavedRemovals.formUnion(error.removals)
        if error.isWholeSet { isRuleSetUnsaved = true }
        tellUnsavedSetup()
    }

    func tellUnsavedSetup() {
        guard let setupCopyProblem, !toldSetupCopyProblem, lastError == nil else { return }
        toldSetupCopyProblem = true
        fail(Self.unsavedSetupTitle, isSetupCopyMissing
            ? tr("\(setupCopyProblem) Your setup is intact and in force. eNGF saves changes to application groups, blocklists and subscribed rule groups, and rules that depend on them, only once it can keep a copy of your setup. Free some space on the disk, or check the folder Backups beside its database. eNGF tries again every minute.")
            : tr("\(setupCopyProblem) Your setup is intact and in force. eNGF tries again every minute to save the changes to application groups, blocklists and subscribed rule groups, and the rules that depend on them."))
    }

    func tellLostSetup() {
        guard isLossUntold, lastError == nil else { return }
        isLossUntold = false
        fail(tr("Not all changes were saved before eNGF quit"),
             tr("Changes to application groups, blocklists and subscribed rule groups, and rules that depend on them, could not be saved. Rules that would have allowed more than you set are turned off. Check your groups, blocklists and rules."))
        persist(.lossTold)
    }

    private static var unsavedSetupTitle: String { tr("Some changes to your setup are not saved") }

    var hasUnsavedSetup: Bool { hasRefusedSetup || refusedInFlight > 0 || unsavedChanges.isSetup || isSetupLost }
    var hasRefusedSetup: Bool { !unsavedAppGroupIDs.isEmpty || !unsavedRuleIDs.isEmpty || !unsavedRemovals.isEmpty || isRuleSetUnsaved || !unsavedLists.isEmpty || !unsavedGroupWrites.isEmpty }

    func requireSavedSetup() throws {
        guard hasUnsavedSetup else { return }
        throw ModelError(title: Self.unsavedSetupTitle, message: unsavedSetupText ?? unsavedReason ?? "")
    }

    func setupCopyMade(by op: PersistOp) {
        if case .appGroups = op { groupWriteFailures = 0 }
        if case .replaceRules = op { groupWriteFailures = 0 }
        guard setupCopyProblem != nil else { return }
        setupCopyProblem = nil
        saveRefusedSetup()
    }

    func tryCopyAgain() {
        checkSetup()
        tellLostSetup()
        if setupCopyProblem != nil { persist(.setupCopy) }
        saveUnsavedChanges()
    }

    func saveRefusedSetup() {
        guard hasRefusedSetup else { return }
        refusedInFlight += 1
        defer { persist(.refusedTried) }
        let waiting = unsavedAppGroupIDs.isEmpty ? nil : unwrittenSetup(), isWhole = isRuleSetUnsaved
        let lists = unsavedLists, writes = unsavedGroupWrites
        if !isWhole {
            unsavedFold.changed.formUnion(unsavedRuleIDs)
            unsavedFold.deleted.formUnion(unsavedRemovals)
        }
        (unsavedAppGroupIDs, unsavedRuleIDs, unsavedRemovals, isRuleSetUnsaved, unsavedLists, unsavedGroupWrites) = ([], [], [], false, [:], [])
        let goes = waiting?.deletedAppGroups.isEmpty == false
        if !isWhole, let waiting, goes, !waiting.appGroups.isEmpty { persist(.appGroups(waiting.appGroups, deleting: [])) }
        if !isWhole, !goes { persistSetup([.appGroups]) }
        for (id, unsaved) in lists {
            guard let list = blocklist(id) else { persist(.deleteBlocklist(id)); continue }
            if unsaved.withoutKey { persistWithoutKey(list) }
            if unsaved.entries || !unsaved.withoutKey { persist(.blocklist(list, withEntries: unsaved.entries)) }
        }
        if isWhole {
            for list in writes.compactMap({ $0.list.flatMap { blocklist($0.id) } }) { persist(.blocklist(list, withEntries: true)) }
            persistRuleSet()
            for id in writes.flatMap(\.deletedLists) where blocklist(id) == nil { persist(.deleteBlocklist(id)) }
            return saveRuleSubscriptionChecks()
        }
        for write in writes.flatMap(asNow) { persist(.ruleGroup(write)) }
        saveUnsavedFold()
        persistSetupList(.hostGroups)
        persistSetupList(.portGroups)
        persistSetupList(.schedules)
        if let text = ruleSubscriptionsText { persist(.setting(StoreKey.ruleSubscriptions, text)) }
        saveRuleSubscriptionChecks()
        if goes { persistSetup([.appGroups]) }
    }

    private func asNow(_ write: RuleGroupWrite) -> [RuleGroupWrite] {
        var now = RuleGroupWrite()
        now.deletedGroup = write.deletedGroup.flatMap { group(id: $0) == nil ? $0 : nil }
        now.deletedLists = write.deletedLists.filter { blocklist($0) == nil }
        now.profiles = profiles.filter { profile in write.profiles.contains { $0.id == profile.id } }
        now.groups = groups.filter { group in write.groups.contains { $0.id == group.id } }
        now.added = rules.filter { rule in write.added.contains { $0.id == rule.id } }
        now.removed = write.removed.filter { rule(id: $0) == nil }
        now.list = write.list.flatMap { blocklist($0.id) }
        now.settings[StoreKey.ruleSubscriptions] = ruleSubscriptionsText
        return [now] + write.groups.filter { group(id: $0.id) == nil }.map { group in
            var gone = RuleGroupWrite()
            gone.deletedGroup = group.id
            return gone
        }
    }

    var unsavedSetupText: String? {
        guard let setupCopyProblem else { return unsavedReason.map { "\(Self.unsavedSetupTitle): \($0)" } }
        return isSetupCopyMissing
            ? tr("Changes to application groups, blocklists and subscribed rule groups, and rules that depend on them, are not saved: eNGF cannot keep a copy of your setup first. Free some space on the disk, or check the folder Backups beside its database.")
            : tr("Changes to application groups, blocklists and subscribed rule groups, and rules that depend on them, are not saved: \(setupCopyProblem)")
    }
}
