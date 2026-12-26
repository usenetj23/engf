import Foundation
import ENGFCore

extension AppModel {
    var ruleSnapshot: RuleSetSnapshot {
        RuleSetSnapshot(rules: rules, groups: groups, appGroups: appGroups, hostGroups: hostGroups, portGroups: portGroups,
                        order: evaluationOrder)
    }

    func observeRuleChange() {
        guard isLoaded, !isRestoringRules else { return }
        ruleHistory.observe(ruleSnapshot)
    }

    func startRuleHistoryAnew() {
        ruleHistory = RuleHistory()
        observeRuleChange()
    }

    var undoRuleTitle: String? { ruleHistory.undoSummary }
    var redoRuleTitle: String? { ruleHistory.redoSummary }

    func undoRuleChange() {
        guard permitsChange(by: .user), let snapshot = ruleHistory.undo() else { return }
        restore(snapshot)
    }

    func redoRuleChange() {
        guard permitsChange(by: .user), let snapshot = ruleHistory.redo() else { return }
        restore(snapshot, isRedo: true)
    }

    private func restore(_ snapshot: RuleSetSnapshot, isRedo: Bool = false) {
        isRestoringRules = true
        defer { isRestoringRules = false }
        changeRulesTogether { putBack(snapshot, isRedo: isRedo) }
    }

    private func putBack(_ snapshot: RuleSetSnapshot, isRedo: Bool) {
        let counters = Dictionary(rules.map { ($0.id, ($0.matchCount, $0.lastMatchedAt)) }, uniquingKeysWith: { first, _ in first })
        let kept = snapshot.rules.map { rule -> Rule in
            var rule = rule
            if let (count, last) = counters[rule.id] { rule.matchCount = count; rule.lastMatchedAt = last }
            return rule
        }
        let groupIDs = Set(snapshot.groups.map(\.id))
        let temporary = rules.filter { $0.lifetime != .forever && groupIDs.contains($0.groupID) }
        let previousGroups = Set(groups.map(\.id)), previousAppGroups = Set(appGroups.map(\.id))
        let previous = rules, previousLists = hostGroups, previousRules = Set(rules.map(\.id)), subscribed = subscribedRuleIDs
        rules = kept + temporary
        groups = snapshot.groups
        appGroups = snapshot.appGroups
        hostGroups = snapshot.hostGroups
        portGroups = snapshot.portGroups
        let gone = previousRules.subtracting(rules.map(\.id)).subtracting(subscribed)
        recordSyncDeletions(gone, merged: isRedo ? mergedAway(previous.filter { gone.contains($0.id) }, lists: previousLists) : [])
        clearSyncDeletions(for: rules.map(\.id))
        if isTopToBottom, let order = snapshot.order { evaluationOrder = order }
        if !isTopToBottom, let saved = savedOrder, let order = snapshot.order {
            savedOrder = EvaluationOrder.keeping(Set(saved).subtracting(order), of: saved, in: order)
        }
        reconcileOrder()
        if let selected = selectedRuleID, rule(id: selected) == nil { selectedRuleID = nil }
        let lists = (try? JSONEncoder().encode(hostGroups)).map { [StoreKey.hostGroups: String(decoding: $0, as: UTF8.self)] } ?? [:]
        persist(.replaceRules(groups: groups, rules: rules, settings: lists))
        for id in previousAppGroups.subtracting(appGroups.map(\.id)) { persist(.deleteAppGroup(id)) }
        persist(.appGroups(appGroups))
        let returned = groupIDs.subtracting(previousGroups)
        if !returned.isEmpty {
            for var profile in profiles where !returned.isSubset(of: profile.enabledGroupIDs) {
                profile.enabledGroupIDs.formUnion(returned)
                updateProfile(profile)
            }
        }
        persistHostGroups()
        persistPortGroups()
        reconcileNewAppRules(answers: isRedo ? Set(rules.map(\.id)).subtracting(previousRules) : [])
        pushConfiguration()
    }
}
