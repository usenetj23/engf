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
        updateProfile(profile)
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

    public func updateGroup(_ group: RuleGroup) {
        guard let i = groups.firstIndex(where: { $0.id == group.id }) else { return }
        groups[i] = group
        persist(.groups([group]))
        pushConfiguration()
    }

    public func setGroupEnabled(_ id: UUID, _ enabled: Bool) {
        guard var changed = group(id: id) else { return }
        changed.isEnabled = enabled
        updateGroup(changed)
    }

    @discardableResult
    public func deleteGroup(_ id: UUID) -> Bool {
        guard group(id: id) != nil else { return false }
        let held = rules.filter { $0.groupID == id }.map(\.id)
        groups.removeAll { $0.id == id }
        for i in profiles.indices where profiles[i].enabledGroupIDs.contains(id) {
            profiles[i].enabledGroupIDs.remove(id)
            persist(.profiles([profiles[i]]))
        }
        dropRules(Set(held), forSync: true, apply: false)
        persist(.deleteGroup(id))
        pushConfiguration()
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


    private func storeAppGroup(_ group: AppGroup) -> AppGroup {
        var stored = group
        stored.members = group.members.map(\.unpinned)
        persist(.appGroups([stored]))
        return stored
    }

    @discardableResult
    public func addAppGroup(name: String, members: [AppRef] = []) -> AppGroup {
        let made = storeAppGroup(AppGroup(name: name, members: members))
        appGroups.append(made)
        pushConfiguration()
        return made
    }

    public func updateAppGroup(_ group: AppGroup) {
        guard let i = appGroups.firstIndex(where: { $0.id == group.id }) else { return }
        appGroups[i] = storeAppGroup(group)
        pushConfiguration()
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
    public func deleteAppGroup(_ id: UUID, deletingRules: Bool) -> Bool {
        guard let group = appGroups.first(where: { $0.id == id }) else { return false }
        let naming = Set(rules(targeting: group).map(\.id))
        guard naming.isEmpty || deletingRules else { return false }
        dropRules(naming, apply: false)
        appGroups.removeAll { $0.id == id }
        persist(.deleteAppGroup(id))
        pushConfiguration()
        return true
    }
}
