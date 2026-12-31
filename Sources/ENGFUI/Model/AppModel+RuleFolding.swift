import Foundation
import ENGFCore

extension AppModel {
    var folding: RuleFolding {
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
        let held = changeRulesTogether { hold(folds, in: kept, dropping: gone) }
        return held.isEmpty ? 0 : gone.count
    }

    func foldAnswer(_ rule: Rule, for request: ConnectionRequest) -> Rule? {
        guard rule.lifetime == .forever, validate(rule).isEmpty else { return nil }
        let verdict = isTopToBottom ? evaluateIgnoringPause(request) : nil
        guard let fold = folding.fold(taking: rule, decider: verdict?.matchedRuleID ?? verdict?.matchedBlocklistID),
              let keeper = self.rule(id: fold.keeper) else { return nil }
        return changeRulesTogether { hold([fold], in: [keeper]) }.first
    }

    enum ServerRemoval {
        case removed
        case isOnlyServer
        case refused
    }

    func removeServer(_ entry: String, fromListOf id: UUID) -> ServerRemoval {
        guard rule(id: id)?.condition.server == .group(id), let index = hostGroups.firstIndex(where: { $0.id == id }),
              hostGroups[index].entries.count > 1, hostGroups[index].entries.contains(entry) else { return .isOnlyServer }
        let whole = hostGroups[index]
        var fewer = whole
        fewer.entries.removeAll { $0 == entry }
        var commands = [LiveSetup.Command.change(fewer)]
        let changed = rules.filter { $0.condition.server == .group(id) }.map { rule in
            var rule = rule
            rule.modifiedAt = clock()
            guard rule.id != id else { return rule }
            rule.condition.server = .group(rule.id)
            if hostGroups.contains(where: { $0.id == rule.id }) { commands.append(.delete(.hostGroups, rule.id, LiveSetup.Uses(rules: 0))) }
            var own = whole
            own.id = rule.id
            commands.append(.add(own, LiveSetup.Uses(rules: 0)))
            return rule
        }
        guard changeSetup(commands, by: .app, isPart: true) else { return .refused }
        rules = rules.map { rule in changed.first { $0.id == rule.id } ?? rule }
        saveWithLists(changed)
        pushConfiguration()
        return .removed
    }

    func saveWithLists(_ changed: [Rule], deleting gone: Set<UUID> = [], order: [UUID]? = nil, saved: [UUID]? = nil) {
        let encoder = JSONEncoder()
        guard let lists = hostGroupsToSave() else { return }
        var settings = [StoreKey.hostGroups: lists.text]
        for (key, order) in [(StoreKey.evaluationOrder, order ?? evaluationOrder), (StoreKey.savedEvaluationOrder, saved ?? savedOrder)] {
            guard let order, let data = try? encoder.encode(order) else { continue }
            settings[key] = String(decoding: data, as: UTF8.self)
        }
        persist(.rulesWithLists(changed, deleting: Array(gone), settings: settings), confirming: lists.confirming)
    }

    func saveUnsavedFold() {
        let (changed, deleted) = unsavedFold
        guard !isSavingRuleSet, !changed.isEmpty || !deleted.isEmpty else { return }
        unsavedFold = ([], [])
        saveWithLists(rules.filter { changed.contains($0.id) }, deleting: deleted.subtracting(rules.map(\.id)))
    }

    func mergedAway(_ gone: [Rule], lists: [HostGroup]) -> Set<UUID> {
        Set(gone.filter { rule in rules.contains { RuleFolding.holds(rule, listedIn: lists, $0, in: hostGroups) } }.map(\.id))
    }

    @discardableResult
    private func hold(_ folds: [RuleFolding.Fold], in keepers: [Rule], dropping others: Set<UUID> = []) -> [Rule] {
        let entries = Dictionary(folds.map { ($0.keeper, $0.entries) }, uniquingKeysWith: { first, _ in first })
        var commands: [LiveSetup.Command] = [], replaced: [UUID: Rule] = [:]
        let lists = Dictionary(hostGroups.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for keeper in keepers {
            guard let servers = entries[keeper.id] else { continue }
            var rule = keeper
            if keeper.condition.server != .group(keeper.id) { rule.id = UUID() }
            rule.condition.server = .group(rule.id)
            rule.modifiedAt = clock()
            replaced[keeper.id] = rule
            if var list = lists[rule.id] {
                list.entries = servers
                commands.append(.change(list))
            } else {
                commands.append(.add(HostGroup(id: rule.id, name: Self.listName(for: keeper), entries: servers), LiveSetup.Uses(rules: 0)))
            }
        }
        let renamed = replaced.filter { $0.key != $0.value.id }.mapValues(\.id), gone = others.union(renamed.keys)
        commands += gone.filter { lists[$0] != nil }.map { .delete(.hostGroups, $0, LiveSetup.Uses(rules: 0)) }
        guard changeSetup(commands, by: .app, isPart: true) else { return [] }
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
        let port = rule.condition.port == .any ? "any port" : "port \(Localization.inEnglish { rule.condition.port.title })"
        return "Servers of \(rule.appRef?.name ?? "any app"), \(port)" + (rule.condition.direction == .incoming ? ", incoming" : "")
    }

    func dropLists(ofRules ids: Set<UUID>) -> Bool {
        let named = Set(rules.flatMap(\.objectIDs))
        let gone = hostGroups.filter { ids.contains($0.id) && !named.contains($0.id) }
        guard !gone.isEmpty else { return false }
        return changeSetup(gone.map { .delete(.hostGroups, $0.id, LiveSetup.Uses(rules: 0)) }, by: .app, isPart: true)
    }
}
