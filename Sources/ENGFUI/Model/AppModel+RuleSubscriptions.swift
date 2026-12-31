import Foundation
import ENGFCore

struct RuleGroupPreview {
    var url: URL
    var groupID: UUID?
    var content: RuleGroupContent
    var validators: BlocklistDownload.Validators
    var added: [Rule]
    var removed: Int
    var dropped: Int
    var entries: BlocklistEntries
    var entriesBefore: Int
    var isShrunken: Bool
    var leftOut: Int
    var version: Date?
}

extension AppModel {
    func ruleSubscription(ofGroup id: UUID) -> RuleGroupSubscription? { ruleSubscriptions.first { $0.groupID == id } }

    func ruleSubscription(ofList id: UUID) -> RuleGroupSubscription? { ruleSubscriptions.first { $0.listID == id } }

    func ruleSubscriptionCheck(_ subscription: RuleGroupSubscription) -> RuleGroupCheck? {
        ruleSubscriptionChecks[subscription.groupID].flatMap { $0.version == subscription.updatedAt ? $0 : nil }
    }

    var subscribedRuleIDs: Set<UUID> {
        guard !ruleSubscriptions.isEmpty else { return [] }
        return ruleSubscriptions.reduce(into: []) { found, subscription in
            for item in subscription.items { if let rule = rule(id: item.id), subscription.owns(rule, as: item) { found.insert(item.id) } }
        }
    }

    func restoreRuleSubscriptions(_ saved: [RuleGroupSubscription], checks: [UUID: RuleGroupCheck]) {
        var seen = Set<UUID>()
        ruleSubscriptions = saved.filter {
            BlocklistDownload.subscriptionURL($0.url.absoluteString) != nil && (group(id: $0.groupID) != nil || rowsSkippedAtLoad)
                && seen.insert($0.groupID).inserted
        }
        ruleSubscriptionChecks = checks.filter { seen.contains($0.key) }
        let kept = Set(ruleSubscriptions.compactMap(\.listID))
        var write = RuleGroupWrite()
        for subscription in saved {
            guard let id = subscription.listID, !kept.contains(id), let list = blocklist(id), !list.isBuiltIn, list.remoteURL == subscription.url else { continue }
            write.profiles += forgetBlocklist(id)
            write.deletedLists.append(id)
        }
        guard !write.deletedLists.isEmpty else { return }
        write.settings[StoreKey.ruleSubscriptions] = Self.text(ruleSubscriptions)
        persist(.ruleGroup(write))
    }


    func previewRuleGroup(url: URL, updating groupID: UUID? = nil) async throws -> RuleGroupPreview {
        if groupID == nil, let known = ruleSubscriptions.first(where: { $0.url == url }), let group = group(id: known.groupID) {
            throw Self.blocklistError(7, tr("The group “\(group.title)” is subscribed to this address."))
        }
        let explain = ownDownloadExplainer(url), fetch = fetchRuleGroup
        let content: RuleGroupContent, validators: BlocklistDownload.Validators
        do {
            (content, validators) = try await Task.detached(priority: .userInitiated) { try await fetch(url, nil) }.value
        } catch { throw explain(error) }
        let subscription = groupID.flatMap(ruleSubscription(ofGroup:))
        if groupID != nil, subscription == nil { throw Self.blocklistError(8, tr("The group is no longer subscribed.")) }
        let plan = plan(content, for: subscription ?? RuleGroupSubscription(groupID: UUID(), url: url, updatedAt: clock()))
        return RuleGroupPreview(url: url, groupID: groupID, content: content, validators: validators, added: plan.added, removed: plan.removed.count - plan.moved.count, dropped: plan.removed.count,
                                entries: plan.entries, entriesBefore: subscription?.listID.flatMap(blocklist)?.entries.count ?? 0,
                                isShrunken: subscription.map { content.isShrunken(from: $0.contentCount) } ?? false,
                                leftOut: plan.leftOut, version: subscription?.updatedAt)
    }

    private func plan(_ content: RuleGroupContent, for subscription: RuleGroupSubscription) -> RuleGroupPlan {
        let placed = ruleSeparators.reduce(into: Set<UUID>()) { $0.formUnion($1.members); $0.formUnion($1.excluded ?? []) }
        return RuleGroupPlan(content, for: subscription, rules: rules, listBlocks: listBlocksLikeRules(subscription), placed: placed,
                             inOrder: isTopToBottom, now: clock())
    }

    func isCurrent(_ preview: RuleGroupPreview) -> Bool { preview.groupID.flatMap(ruleSubscription(ofGroup:))?.updatedAt == preview.version }

    @discardableResult
    func takeRuleGroup(_ preview: RuleGroupPreview) async -> UUID? {
        guard isCurrent(preview) else { return nil }
        do { try requireRoom(for: preview.added.count, inPlaceOf: preview.dropped) } catch {
            fail(tr("Couldn’t save changes"), error.localizedDescription)
            return nil
        }
        if let id = preview.groupID {
            let takesBack = await takesBack(preview.content, from: id)
            guard isCurrent(preview), permitsChange(by: .user, raisesProtection: !takesBack) else { return nil }
            await applyRuleGroup(preview.content, validators: preview.validators, to: id, at: clock())
            return id
        }
        guard !ruleSubscriptions.contains(where: { $0.url == preview.url }) else { return nil }
        let now = clock()
        let group = RuleGroup(name: preview.content.name, color: nextGroupColor, sortOrder: nextGroupSlot)
        changeRulesTogether {
            groups.append(group)
            ruleSubscriptions.append(RuleGroupSubscription(groupID: group.id, url: preview.url, updatedAt: now))
            finishRuleGroup(preview.content, validators: preview.validators, to: group.id, entriesDiffer: true, at: now)
            enableInActiveProfile(group: group.id)
        }
        startRuleHistoryAnew()
        auditLog?.append("rule group subscribed", "\(group.name): \(preview.url.host() ?? ""), \(preview.added.count) deny rules, \(preview.entries.count) blocklist entries")
        return group.id
    }

    private func takesBack(_ content: RuleGroupContent, from id: UUID) async -> Bool {
        guard isSettingsLocked, let subscription = ruleSubscription(ofGroup: id) else { return false }
        let plan = plan(content, for: subscription)
        guard plan.removed == plan.moved else { return true }
        let old = subscription.listID.flatMap(blocklist)?.entries ?? []
        let entries = plan.entries
        return await Task.detached(priority: .userInitiated) { !BlocklistDiff(old: old, new: entries).removed.isEmpty }.value
    }


    func refreshDueRuleGroups(now: Date) {
        dropOrphanedRuleSubscriptions()
        guard settings.autoUpdateBlocklists else { return }
        for subscription in ruleSubscriptions where group(id: subscription.groupID) != nil && !refreshingRuleGroupIDs.contains(subscription.id) {
            let interval = subscription.listID.flatMap(blocklist)?.chosenInterval
            guard ruleSubscriptionCheck(subscription)?.isDue(interval: interval, now: now) ?? true else { continue }
            Task { [weak self] in await self?.refreshRuleGroup(subscription.id) }
        }
    }

    func refreshRuleGroup(_ id: UUID) async {
        guard let subscription = ruleSubscription(ofGroup: id), refreshingRuleGroupIDs.insert(id).inserted else { return }
        defer { refreshingRuleGroupIDs.remove(id) }
        let list = subscription.listID.flatMap(blocklist)
        let isWhole = list.map { $0.entries.count == subscription.entryCount } ?? true
        let validators = isWhole ? ruleSubscriptionCheck(subscription)?.validators : nil
        let fetch = fetchRuleGroup, url = subscription.url
        let result = await Task.detached(priority: .utility) { () -> Result<(RuleGroupContent, BlocklistDownload.Validators), Error> in
            do { return .success(try await fetch(url, validators)) } catch { return .failure(error) }
        }.value
        if case .failure(let error) = result, Self.isCancellation(error) { return }
        guard let current = ruleSubscription(ofGroup: id), current.updatedAt == subscription.updatedAt else { return }
        let now = clock()
        switch result {
        case .failure(BlocklistDownload.Failure.notModified):
            noteRuleGroupCheck(current, validators: validators ?? .init(), at: now)
        case .failure(let error):
            noteRuleGroupCheck(current, validators: validators ?? .init(), problem: error.localizedDescription, at: now)
        case .success(let (content, received)):
            if content.isShrunken(from: current.contentCount) {
                let problem = stored("The file now holds \(content.count) items instead of \(current.contentCount). eNGF keeps the previous ones until you take the update.")
                noteRuleGroupCheck(current, validators: validators ?? .init(), problem: problem, isWaiting: true, at: now)
            } else if settings.reviewBlocklistUpdates, await changesAnything(content, in: current) {
                noteRuleGroupCheck(current, validators: validators ?? .init(), problem: stored("An update waits for your review."), isWaiting: true, at: now)
            } else {
                await applyRuleGroup(content, validators: received, to: id, at: now)
            }
        }
    }

    private func changesAnything(_ content: RuleGroupContent, in subscription: RuleGroupSubscription) async -> Bool {
        let plan = plan(content, for: subscription)
        guard plan.added.isEmpty, plan.removed.isEmpty else { return true }
        return await listDiffers(plan.entries, for: subscription)
    }

    private func listDiffers(_ entries: BlocklistEntries, for subscription: RuleGroupSubscription) async -> Bool {
        if let id = subscription.listID, blocklist(id) == nil { return false }
        let old = subscription.listID.flatMap(blocklist)?.entries ?? []
        return await Task.detached(priority: .utility) { Self.entriesDiffer(entries, from: old) }.value
    }

    private func applyRuleGroup(_ content: RuleGroupContent, validators: BlocklistDownload.Validators, to id: UUID, at now: Date) async {
        guard let subscription = ruleSubscription(ofGroup: id) else { return }
        let differs = await listDiffers(plan(content, for: subscription).entries, for: subscription)
        guard ruleSubscription(ofGroup: id)?.updatedAt == subscription.updatedAt else { return }
        if finishRuleGroup(content, validators: validators, to: id, entriesDiffer: differs, at: now) { startRuleHistoryAnew() }
    }

    @discardableResult
    func finishRuleGroup(_ content: RuleGroupContent, validators: BlocklistDownload.Validators, to id: UUID, entriesDiffer: Bool, at now: Date) -> Bool {
        guard let i = ruleSubscriptions.firstIndex(where: { $0.groupID == id }), let group = group(id: id) else { return false }
        let isNew = ruleSubscriptions[i].contentCount == 0
        let plan = plan(content, for: ruleSubscriptions[i])
        let gone = plan.removed.subtracting(plan.moved).compactMap(rule(id:)).map(ruleTitle).sorted()
        var write = RuleGroupWrite()
        write.groups = isNew ? [group] : []
        write.removed = Array(plan.removed)
        do { write.added = try bringRules(plan.added, gone: plan.removed) } catch {
            noteRuleGroupCheck(ruleSubscriptions[i], validators: .init(), problem: error.localizedDescription, at: now)
            return false
        }
        if let selected = selectedRuleID, plan.removed.contains(selected) { selectedRuleID = nil }
        let before = ruleSubscriptions[i].listID.flatMap(blocklist)?.entries.count ?? 0
        let hadList = ruleSubscriptions[i].listID != nil
        if entriesDiffer || !plan.moved.isEmpty { write.list = takeEntries(plan.entries, forSubscriptionAt: i, named: group.name, at: now) }
        let changed = !write.added.isEmpty || !plan.removed.isEmpty || write.list != nil
        ruleSubscriptions[i].items = plan.items
        ruleSubscriptions[i].contentCount = content.count
        ruleSubscriptions[i].entryCount = plan.entries.count
        ruleSubscriptions[i].listsPlainRules = plan.listsPlainRules ? true : nil
        if changed { ruleSubscriptions[i].updatedAt = max(now, ruleSubscriptions[i].updatedAt.addingTimeInterval(0.001)) }
        write.settings[StoreKey.ruleSubscriptions] = Self.text(ruleSubscriptions)
        persist(.ruleGroup(write))
        if !hadList, let list = write.list { turnOn(list.id, whereGroupIs: id) }
        noteRuleGroupCheck(ruleSubscriptions[i], validators: validators, at: now)
        if changed, !isNew {
            var parts = ["\(write.added.count) deny rules added", "\(gone.count) removed"]
            if !plan.moved.isEmpty { parts.append("\(plan.moved.count) moved to the blocklist") }
            if plan.leftOut > 0 { parts.append("\(plan.leftOut) left out, too many for top to bottom order") }
            if write.list != nil { parts.append("\(before) blocklist entries became \(plan.entries.count)") }
            if !gone.isEmpty { parts.append("no longer blocked: " + gone.prefix(20).joined(separator: "; ") + (gone.count > 20 ? "; and more" : "")) }
            auditLog?.append("rule group updated", "\(group.name): " + parts.joined(separator: ", "))
        }
        if changed { pushConfiguration() }
        return changed
    }

    private func takeEntries(_ entries: BlocklistEntries, forSubscriptionAt i: Int, named name: String, at now: Date) -> Blocklist? {
        if let id = ruleSubscriptions[i].listID {
            guard let place = blocklists.firstIndex(where: { $0.id == id }) else { return nil }
            blocklists[place].entries = entries
            blocklists[place].updatedAt = now
            return blocklists[place]
        }
        guard !entries.isEmpty else { return nil }
        let list = Blocklist(name: name, summary: stored("The servers blocked by the rule group “\(name)”, updated with it. It blocks only while the group applies."),
                             source: .remote(url: ruleSubscriptions[i].url), entries: entries, updatedAt: now,
                             sortOrder: Self.slot(after: blocklists.map(\.sortOrder)), checkedAt: now)
        ruleSubscriptions[i].listID = list.id
        blocklists.append(list)
        return list
    }


    func isGroupInForce(_ id: UUID) -> Bool {
        guard let group = group(id: id), group.isEnabled, isHere(group.machineID) else { return false }
        return ruleSeparators.holder(ofGroup: id)?.isActive != false
    }

    func followsActiveProfile(_ list: Blocklist) -> Bool {
        guard let subscription = ruleSubscription(ofList: list.id), let profile = activeProfile else { return true }
        return profile.enabledGroupIDs.contains(subscription.groupID) && profile.enabledBlocklistIDs.contains(list.id)
    }

    func followingGroups(_ profile: Profile, before: Profile?) -> Profile {
        var next = profile
        for subscription in ruleSubscriptions {
            guard let list = subscription.listID else { continue }
            let isOn = profile.enabledGroupIDs.contains(subscription.groupID)
            if !isOn { next.enabledBlocklistIDs.remove(list) } else if before?.enabledGroupIDs.contains(subscription.groupID) != true { next.enabledBlocklistIDs.insert(list) }
        }
        return next
    }

    func withoutListsOfMissingGroups(_ profile: Profile) -> Profile {
        let missing = ruleSubscriptions.filter { !profile.enabledGroupIDs.contains($0.groupID) }.compactMap(\.listID)
        guard !profile.enabledBlocklistIDs.isDisjoint(with: missing) else { return profile }
        var next = profile
        next.enabledBlocklistIDs.subtract(missing)
        return next
    }

    private func turnOn(_ list: UUID, whereGroupIs group: UUID) {
        for profile in profiles where profile.enabledGroupIDs.contains(group) { editProfile(profile.id, by: .app) { $0.enabledBlocklistIDs.insert(list) } }
    }

    private func listBlocksLikeRules(_ subscription: RuleGroupSubscription) -> Bool {
        guard let id = subscription.listID else { return true }
        guard let list = blocklist(id), list.isEnabled, list.scope == .allApps, list.machineID == nil, ruleSeparators.holder(of: id) == nil else { return false }
        return profiles.allSatisfy { !$0.enabledGroupIDs.contains(subscription.groupID) || $0.enabledBlocklistIDs.contains(id) }
    }

    private func noteRuleGroupCheck(_ subscription: RuleGroupSubscription, validators: BlocklistDownload.Validators, problem: String? = nil,
                                    isWaiting: Bool = false, at now: Date) {
        if let problem, ruleSubscriptionCheck(subscription)?.problem == nil {
            noticeListFailure(group(id: subscription.groupID)?.title ?? "", problem, title: tr("Rule group not updated"))
        }
        ruleSubscriptionChecks[subscription.groupID] = RuleGroupCheck(version: subscription.updatedAt, checkedAt: now, validators: validators,
                                                                      problem: problem, isWaiting: isWaiting)
        if let i = blocklists.firstIndex(where: { $0.id == subscription.listID }) {
            blocklists[i].checkedAt = now
            blocklists[i].lastError = problem
            persist(.blocklist(blocklists[i], withEntries: false))
        }
        saveRuleSubscriptionChecks()
    }


    func end(_ subscription: RuleGroupSubscription, in write: inout RuleGroupWrite) {
        ruleSubscriptions.removeAll { $0.groupID == subscription.groupID }
        ruleSubscriptionChecks[subscription.groupID] = nil
        write.settings[StoreKey.ruleSubscriptions] = Self.text(ruleSubscriptions)
        write.settings[StoreKey.ruleSubscriptionChecks] = Self.text(ruleSubscriptionChecks)
        if let list = subscription.listID.flatMap(blocklist) {
            let changed = forgetBlocklist(list.id)
            write.profiles = write.profiles.filter { old in !changed.contains { $0.id == old.id } } + changed
            write.deletedLists.append(list.id)
            auditLog?.append("blocklist removed", list.name)
        }
        auditLog?.append("rule group unsubscribed", subscription.url.host() ?? "")
    }

    @discardableResult
    func dropOrphanedRuleSubscriptions() -> Bool {
        let orphans = rowsSkippedAtLoad ? [] : ruleSubscriptions.filter { group(id: $0.groupID) == nil }
        for subscription in orphans {
            var write = RuleGroupWrite()
            end(subscription, in: &write)
            persist(.ruleGroup(write))
        }
        return !orphans.isEmpty
    }

    @discardableResult
    func followReplacedRules(before: Set<UUID>) -> Bool {
        var changed = false
        ruleSubscriptions = ruleSubscriptions.map { subscription in
            var next = subscription
            let present = Set(rules.map(\.id)), known = Set(subscription.items.map(\.id))
            let twins = Dictionary(rules.filter { rule in
                !known.contains(rule.id) && subscription.owns(rule, as: .init(id: rule.id, condition: rule.condition))
            }.map { ($0.condition, $0.id) }, uniquingKeysWith: { first, _ in first })
            next.items = subscription.items.compactMap { item in
                guard before.contains(item.id), !present.contains(item.id) else { return item }
                return twins[item.condition].map { .init(id: $0, condition: item.condition) }
            }
            guard next != subscription else { return subscription }
            next.updatedAt = max(clock(), subscription.updatedAt.addingTimeInterval(0.001))
            ruleSubscriptionChecks[subscription.groupID] = nil
            changed = true
            return next
        }
        return changed
    }

    var ruleSubscriptionsText: String? { Self.text(ruleSubscriptions) }

    private static func text(_ value: some Encodable) -> String? { (try? JSONEncoder().encode(value)).map { String(decoding: $0, as: UTF8.self) } }

    func saveRuleSubscriptionChecks() {
        if let text = Self.text(ruleSubscriptionChecks) { persist(.setting(StoreKey.ruleSubscriptionChecks, text)) }
    }
}
