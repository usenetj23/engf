import Foundation
import ENGFCore

extension AppModel {
    var nextGroupColor: GroupColor {
        let used = Set(groups.map(\.color))
        return GroupColor.allCases.first { !used.contains($0) } ?? GroupColor.allCases[groups.count % GroupColor.allCases.count]
    }

    var nextGroupSlot: Int { Self.slot(after: groups.map(\.sortOrder)) }

    func enableInActiveProfile(group: UUID? = nil, blocklist: UUID? = nil) {
        guard var profile = activeProfile else { return }
        if let group { profile.enabledGroupIDs.insert(group) }
        if let blocklist { profile.enabledBlocklistIDs.insert(blocklist) }
        guard isSetupLost else { return updateProfile(profile) }
        profiles = profiles.map { $0.id == profile.id ? profile : $0 }
        persist(.profiles([profile]))
        pushConfiguration()
    }

    func appendGroup(_ group: RuleGroup) {
        groups.append(group)
        persist(.groups([group]))
    }

    @discardableResult
    public func addGroup(name: String, color: GroupColor = .blue) -> RuleGroup {
        let made = RuleGroup(name: name, color: color, sortOrder: nextGroupSlot)
        appendGroup(made)
        enableInActiveProfile(group: made.id)
        return made
    }

    @discardableResult
    public func updateGroup(_ group: RuleGroup, by origin: ChangeOrigin = .user) -> Bool {
        guard self.group(id: group.id) != nil, changeSetup([.change(group)], by: origin, isPart: true) else { return false }
        persist(.groups([group]))
        pushConfiguration()
        return true
    }

    public func setGroupEnabled(_ id: UUID, _ enabled: Bool, by origin: ChangeOrigin = .user) {
        guard var changed = group(id: id) else { return }
        changed.isEnabled = enabled
        updateGroup(changed, by: origin)
    }

    @discardableResult
    public func deleteGroup(_ id: UUID, by origin: ChangeOrigin = .user) -> Bool {
        guard group(id: id) != nil else { return false }
        let subscription = ruleSubscription(ofGroup: id), users = profiles.filter { $0.enabledGroupIDs.contains(id) }.map(\.id)
        guard changeSetup([.delete(.groups, id)], by: origin, isPart: true) else { return false }
        var write = RuleGroupWrite()
        write.deletedGroup = id
        let held = rules.filter { $0.groupID == id }.map(\.id)
        write.profiles = profiles.filter { users.contains($0.id) }
        if origin != .app { newAppRulesDeleted(Set(held)) }
        dropRules(Set(held), forSync: true, apply: false, saves: false)
        if let subscription { end(subscription, in: &write) }
        let lists = unwrittenSetup().flatMap { unwritten in unwritten.settings[.hostGroups].map { (text: $0, revision: unwritten.revision) } }
        if let lists { write.settings[StoreKey.hostGroups] = lists.text }
        persist(.ruleGroup(write), confirming: lists.map { SetupConfirmation(kinds: [.hostGroups], revision: $0.revision) })
        pushConfiguration()
        if subscription != nil { startRuleHistoryAnew() }
        return true
    }


    public var hasAppleServices: Bool {
        rules.contains { $0.condition.app == .appleServices } || group(id: AppleServices.groupID) != nil
    }

    public func acceptAppleServicesOffer() {
        answerAppleServicesOffer()
        if !hasAppleServices { insertAppleServices() }
        pushConfiguration()
    }

    public func declineAppleServicesOffer() { answerAppleServicesOffer() }

    private func answerAppleServicesOffer() {
        appleServicesOfferPending = false
        persist(.setting(StoreKey.appleServicesOffered, Self.flag(true)))
    }

    func insertAppleServices() {
        let now = clock()
        let everywhere = Set(profiles.map(\.id))
        add(AppleServices.group(sortOrder: nextGroupSlot), rules: AppleServices.rules(createdAt: now), enabledIn: everywhere)
        insertAppleICloud(isEnabled: true, enabledIn: everywhere, createdAt: now)
        persist(.setting(StoreKey.appleServicesOffered, Self.flag(true)))
    }

    func insertLocalDiscovery() {
        add(LocalDiscovery.group(sortOrder: nextGroupSlot), rules: LocalDiscovery.rules(createdAt: clock()), enabledIn: Set(profiles.map(\.id)))
    }

    func replaceLegacyAppleServices() {
        guard let legacy = rules.first(where: AppleServices.isUntouchedLegacyRule),
              let old = group(id: legacy.groupID) else { return }
        let enabledIn = Set(profiles.filter { $0.enabledGroupIDs.contains(old.id) }.map(\.id))
        let now = clock()
        dropRules([legacy.id], apply: false)
        add(old, rules: AppleServices.rules(createdAt: now), enabledIn: [])
        insertAppleICloud(isEnabled: old.isEnabled, enabledIn: enabledIn, createdAt: now)
    }

    private func insertAppleICloud(isEnabled: Bool, enabledIn: Set<UUID>, createdAt: Date) {
        let existing = groups.first { $0.id == AppleServices.iCloudGroupID || $0.name == AppleServices.iCloudGroupName }
        var new = AppleServices.iCloudGroup(sortOrder: nextGroupSlot)
        new.isEnabled = isEnabled
        add(existing ?? new, rules: AppleServices.iCloudRules(createdAt: createdAt), enabledIn: existing == nil ? enabledIn : [])
    }

    private func add(_ group: RuleGroup, rules new: [Rule], enabledIn profileIDs: Set<UUID>) {
        if self.group(id: group.id) == nil { appendGroup(group) }
        let held = rules.filter { $0.groupID == group.id }
        var next = endOfGroup(group.id)
        let missing = new.compactMap { rule -> Rule? in
            guard !held.contains(where: { $0.condition == rule.condition }) else { return nil }
            var rule = rule
            rule.groupID = group.id
            rule.sortOrder = next
            next += 1
            return rule
        }
        rules.append(contentsOf: missing)
        persist(.rules(missing))
        for i in profiles.indices where profileIDs.contains(profiles[i].id) {
            profiles[i].enabledGroupIDs.insert(group.id)
            persist(.profiles([profiles[i]]))
        }
    }


    @discardableResult
    public func addAppGroup(name: String, members: [AppRef] = []) -> AppGroup {
        let group = AppGroup(name: name, members: members)
        changeSetup([.add(group, LiveSetup.Uses(rules: 0))], by: .user)
        return appGroups.first { $0.id == group.id } ?? group
    }

    public func updateAppGroup(_ group: AppGroup, by origin: ChangeOrigin = .user) {
        changeSetup([.change(group)], by: origin)
    }

    @discardableResult
    func addApplications(_ appIDs: [String], toGroup id: UUID) -> Bool {
        guard var group = appGroups.first(where: { $0.id == id }) else { return false }
        let count = group.members.count
        for appID in appIDs {
            guard let app = connections.first(where: { $0.app.id == appID })?.app, !group.contains(app) else { continue }
            group.members.append(app.ref())
        }
        guard group.members.count > count else { return false }
        updateAppGroup(group)
        return true
    }

    @discardableResult
    public func deleteAppGroup(_ id: UUID, deletingRules: Bool, by origin: ChangeOrigin = .user) -> Bool {
        guard let group = appGroups.first(where: { $0.id == id }) else { return false }
        let naming = Set(rules(targeting: group).map(\.id))
        return changeSetup([.delete(.appGroups, id, LiveSetup.Uses(rules: naming.count), takesRules: deletingRules)], by: origin) {
            dropRules(naming, apply: false)
        }
    }
}
