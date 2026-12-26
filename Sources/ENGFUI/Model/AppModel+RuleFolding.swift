import Foundation
import ENGFCore

extension AppModel {
    private var folding: RuleFolding {
        let watched = newAppRuleIDs, subscribed = subscribedRuleIDs
        let fixed: Set<UUID> = [ServiceCatalog.groupID, Self.blockedTrackersGroupID, Scanners.groupID]
        let order = evaluationOrder ?? (savedOrder == nil ? nil : startingOrder)
        return RuleFolding(rules: enforcedRules, order: order, blocklists: Set(blocklists.map(\.id)),
                           hostGroups: hostGroups, section: { [ruleSeparators] in ruleSeparators.holder(for: $0)?.id }, isKept: { rule in
            fixed.contains(rule.groupID) || BuiltInRules.isBuiltIn(ruleID: rule.id) || watched.contains(rule.id) || subscribed.contains(rule.id)
        })
    }

    func mergeableRules() -> [RuleFolding.Fold] { folding.folds() }

    @discardableResult
    func mergeRules() -> Int? {
        guard permitsChange(by: .user) else { return nil }
        let folds = mergeableRules()
        guard !folds.isEmpty else { return 0 }
        let byID = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let kept = folds.compactMap { fold -> Rule? in
            guard var keeper = byID[fold.keeper] else { return nil }
            let others = fold.others.compactMap { byID[$0] }
            keeper.matchCount += others.reduce(0) { $0 + $1.matchCount }
            keeper.lastMatchedAt = ([keeper] + others).compactMap(\.lastMatchedAt).max()
            return keeper
        }
        let gone = Set(folds.flatMap(\.others))
        _ = changeRulesTogether {
            hold(folds, in: kept, dropping: gone)
        }
        return gone.count
    }

    func foldAnswer(_ rule: Rule, for request: ConnectionRequest) -> Rule? {
        guard rule.lifetime == .forever, validate(rule).isEmpty else { return nil }
        let verdict = isTopToBottom ? evaluateIgnoringPause(request) : nil
        guard let fold = folding.fold(taking: rule, decider: verdict?.matchedRuleID ?? verdict?.matchedBlocklistID),
              let keeper = self.rule(id: fold.keeper) else { return nil }
        return changeRulesTogether { hold([fold], in: [keeper]) }.first
    }

    func removeServer(_ entry: String, fromListOf id: UUID) -> Bool {
        guard rule(id: id)?.condition.server == .group(id), let index = hostGroups.firstIndex(where: { $0.id == id }),
              hostGroups[index].entries.count > 1, hostGroups[index].entries.contains(entry) else { return false }
        let whole = hostGroups[index]
        let changed = rules.filter { $0.condition.server == .group(id) }.map { rule in
            var rule = rule
            rule.modifiedAt = clock()
            guard rule.id != id else { return rule }
            rule.condition.server = .group(rule.id)
            hostGroups.removeAll { $0.id == rule.id }
            var own = whole
            own.id = rule.id
            hostGroups.append(own)
            return rule
        }
        if let index = hostGroups.firstIndex(where: { $0.id == id }) { hostGroups[index].entries.removeAll { $0 == entry } }
        rules = rules.map { rule in changed.first { $0.id == rule.id } ?? rule }
        saveWithLists(changed)
        pushConfiguration()
        return true
    }

    func saveWithLists(_ changed: [Rule], deleting gone: Set<UUID> = [], order: [UUID]? = nil, saved: [UUID]? = nil) {
        let encoder = JSONEncoder()
        guard let lists = try? encoder.encode(hostGroups) else { return }
        var settings = [StoreKey.hostGroups: String(decoding: lists, as: UTF8.self)]
        for (key, order) in [(StoreKey.evaluationOrder, order ?? evaluationOrder), (StoreKey.savedEvaluationOrder, saved ?? savedOrder)] {
            guard let order, let data = try? encoder.encode(order) else { continue }
            settings[key] = String(decoding: data, as: UTF8.self)
        }
        persist(.rulesWithLists(changed, deleting: Array(gone), settings: settings))
    }

    func saveUnsavedFold() {
        let (changed, deleted) = unsavedFold
        guard !changed.isEmpty || !deleted.isEmpty else { return }
        unsavedFold = ([], [])
        saveWithLists(rules.filter { changed.contains($0.id) }, deleting: deleted.subtracting(rules.map(\.id)))
    }

    func mergedAway(_ gone: [Rule], lists: [HostGroup]) -> Set<UUID> {
        Set(gone.filter { rule in rules.contains { RuleFolding.holds(rule, listedIn: lists, $0, in: hostGroups) } }.map(\.id))
    }

    @discardableResult
    private func hold(_ folds: [RuleFolding.Fold], in keepers: [Rule], dropping others: Set<UUID> = []) -> [Rule] {
        let entries = Dictionary(folds.map { ($0.keeper, $0.entries) }, uniquingKeysWith: { first, _ in first })
        var lists = hostGroups, replaced: [UUID: Rule] = [:]
        for keeper in keepers {
            guard let servers = entries[keeper.id] else { continue }
            var rule = keeper
            if keeper.condition.server != .group(keeper.id) { rule.id = UUID() }
            rule.condition.server = .group(rule.id)
            rule.modifiedAt = clock()
            replaced[keeper.id] = rule
            if let index = lists.firstIndex(where: { $0.id == rule.id }) {
                lists[index].entries = servers
            } else {
                lists.append(HostGroup(id: rule.id, name: Self.listName(for: keeper), entries: servers))
            }
        }
        let renamed = replaced.filter { $0.key != $0.value.id }.mapValues(\.id), gone = others.union(renamed.keys)
        hostGroups = lists.filter { !gone.contains($0.id) }
        let order = evaluationOrder.map { $0.map { renamed[$0] ?? $0 } }
        let saved = renamed.isEmpty ? savedOrder : completeSavedOrder.map { Self.order($0, with: renamed) }
        let changed = keepers.compactMap { replaced[$0.id] }
        saveWithLists(changed, deleting: gone, order: order, saved: saved)
        rules = rules.compactMap { replaced[$0.id] ?? (gone.contains($0.id) ? nil : $0) }
        if !renamed.isEmpty {
            savedOrder = saved
            rememberPlaces(of: renamed)
            if let order { evaluationOrder = order }
        }
        reconcileOrder()
        followSimilarAnswer(into: folds, replaced)
        if let selected = selectedRuleID, gone.contains(selected) { selectedRuleID = renamed[selected] }
        pushConfiguration()
        recordSyncDeletions(gone, merged: gone)
        return changed
    }

    private func followSimilarAnswer(into folds: [RuleFolding.Fold], _ replaced: [UUID: Rule]) {
        guard var answer = similarAnswer, let fold = folds.first(where: { $0.keeper == answer.ruleID || $0.others.contains(answer.ruleID) }),
              let holder = replaced[fold.keeper], let entry = answer.addedEntry ?? RuleFolding.entry(for: answer.condition.server) else { return }
        (answer.ruleID, answer.condition, answer.addedEntry) = (holder.id, holder.condition, entry)
        similarAnswer = answer
    }

    private static func listName(for rule: Rule) -> String {
        let port = rule.condition.port == .any ? "any port" : "port \(rule.condition.port.title)"
        return "Servers of \(rule.appRef?.name ?? "any app"), \(port)" + (rule.condition.direction == .incoming ? ", incoming" : "")
    }

    func dropLists(ofRules ids: Set<UUID>) -> Bool {
        let named = Set(rules.flatMap(\.objectIDs))
        let next = hostGroups.filter { !ids.contains($0.id) || named.contains($0.id) }
        guard next.count != hostGroups.count else { return false }
        hostGroups = next
        return true
    }
}
