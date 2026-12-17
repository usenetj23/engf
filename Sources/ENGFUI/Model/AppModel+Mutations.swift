import Foundation
import AppKit
import ENGFCore

extension AppModel {

    public func pushConfiguration() {
        checkedPrograms.removeAll()
        syncLinkWatches()
        let config = guardedConfiguration(engineConfiguration)
        refreshDenyAllRule(config)
        scheduleVerdictReevaluation()
        watchUntilQuitApps()
        auditRules()
        refreshSinkholeIfNeeded()
        scheduleRuleSync()
        observeRuleChange()
        refreshRouting()
        exitRefreshCheck()
        guard let backend, !storeUnreadable else { return }
        Task { await backend.apply(configuration: config) }
    }

    func refreshDenyAllRule(_ config: RuleEngine.Configuration) {
        guard config.filterEnabled, config.mode == .alert, !config.monitorOnly else {
            if denyAllRuleID != nil { denyAllRuleID = nil }
            return
        }
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: config) ?? RuleEngine(config)
        let id = engine.denyAllRule(at: clock())?.id
        if id != denyAllRuleID { denyAllRuleID = id }
    }

    func fail(_ title: String, _ message: String) { lastError = ModelError(title: title, message: message) }


    public func setMode(_ newMode: OperatingMode, by origin: ChangeOrigin = .app) {
        guard newMode != mode || origin == .app else { return }
        guard permitsChange(by: origin) else { return }
        if origin != .app, let end = settings.learningUntil { closeLearning(endingAt: end) }
        mode = newMode
        persist(.setting(StoreKey.mode, newMode.rawValue))
        pushConfiguration()
    }

    public func setFilterEnabled(_ enabled: Bool, by origin: ChangeOrigin = .app) {
        guard permitsChange(by: origin, raisesProtection: enabled) else { return }
        filterEnabled = enabled
        persist(.setting(StoreKey.filterEnabled, enabled ? "1" : "0"))
        let config = engineConfiguration
        refreshDenyAllRule(config)
        scheduleVerdictReevaluation()
        refreshRouting()
        guard let backend else { return }
        let unreadable = storeUnreadable
        Task {
            await backend.setEnabled(enabled)
            if !unreadable { await backend.apply(configuration: config) }
        }
    }

    public func setMonitorOnly(_ enabled: Bool, by origin: ChangeOrigin = .app) {
        guard permitsChange(by: origin, raisesProtection: !enabled) else { return }
        monitorOnly = enabled
        persist(.setting(StoreKey.monitorOnly, enabled ? "1" : "0"))
        pushConfiguration()
        if !enabled { dropSuggestions() }
    }

    public func switchProfile(_ id: UUID, by origin: ChangeOrigin = .app) {
        guard let p = profiles.first(where: { $0.id == id }), appliesHere(p), permitsChange(by: origin) else { return }
        let domainResolvers = activeProfile?.dnsDomainResolvers
        activeProfileID = id
        if p.dnsDomainResolvers != domainResolvers { refreshDNSResolver() }
        mode = settings.learningUntil != nil && p.mode == .alert ? .silentAllow : p.mode
        persist(.setting(StoreKey.activeProfileID, id.uuidString))
        persist(.setting(StoreKey.mode, mode.rawValue))
        pushConfiguration()
    }

    public func networkChanged(_ context: NetworkContext) {
        let isFirst = !networkReported
        let isChange = context.ssid != network.ssid || context.isEthernet != network.isEthernet
            || (!context.isSamePlace(as: network) && networkReported)
            || (context.signatures != network.signatures && !profileNetworks.isEmpty)
            || (context.isExpensive != network.isExpensive && profiles.contains { $0.activatesOnHotspot == true })
            || (context.isVPNConnected != network.isVPNConnected && profiles.contains { $0.activatesWithVPN == true })
        let vpnDropped = network.isVPNConnected && !context.isVPNConnected
        let isNewPlace = !context.isSamePlace(as: network)
        networkReported = true
        let activityChanged = context.activeKinds != network.activeKinds || isFirst
        if !isFirst, isNewPlace || context.activeKinds != network.activeKinds || context.isTunneled != network.isTunneled {
            lastNetworkChange = clock()
        }
        network = context
        exitNetworkChanged()
        if activityChanged, rules.contains(where: { $0.condition.whileInterface != nil }) { pushConfiguration() }
        if isNewPlace { Task { await checkDNSBypass() } }
        if isNewPlace, !isFirst { homeLocator?.refresh() }
        if isNewPlace { networkChangedForSpoofDetection() }
        if settings.switchProfilesAutomatically { noteRouterMismatch(context, now: clock()) }
        if isChange, !isFirst { askAboutUnknownNetwork(context) }
        guard settings.switchProfilesAutomatically else { return }
        defer { confirmProfileForNetwork() }
        guard isFirst || isChange else { return }
        let usable = profiles.filter(appliesHere)
        let target: Profile?
        if isFirst {
            target = profileForThisNetwork(among: usable)
        } else {
            let selected = ProfileSwitcher.select(from: usable, for: context, networks: profileNetworks)
            let samePlace = profileBeforeVPNPlace?.isSamePlace(as: context) == true
            let before = profileBeforeVPN.flatMap { id in
                usable.first { $0.id == id && $0.activatesWithVPN != true && (samePlace || $0.matches(context, networks: networks(of: $0.id))) }
            }
            let leavesVPNProfile = vpnDropped && activeProfile?.activatesWithVPN == true
            target = leavesVPNProfile && (selected == nil || selected?.isFallback == true) ? before ?? selected : selected
        }
        guard let p = target, p.id != activeProfileID else { return }
        if p.activatesWithVPN == true, activeProfile?.activatesWithVPN != true {
            profileBeforeVPN = isFirst ? nil : activeProfileID
            profileBeforeVPNPlace = isFirst ? nil : context
        }
        switchProfile(p.id)
        if !isFirst { noticeProfileSwitch(to: p) }
    }

    private func confirmProfileForNetwork() {
        profileNetwork = network.fingerprint
        pushConfiguration()
    }

    func appliesHere(_ profile: Profile) -> Bool { profile.isFallback || isHere(profile.machineID) }

    private func profileForThisNetwork(among usable: [Profile]) -> Profile? {
        if let scheduled = scheduledProfileID.flatMap({ id in usable.first { $0.id == id } }) { return scheduled }
        let selected = ProfileSwitcher.select(from: usable, for: network, networks: profileNetworks)
        if network.isVPNConnected, selected?.activatesWithVPN == true { return selected }
        if let active = usable.first(where: { $0.id == activeProfileID }), active.matches(network, networks: networks(of: active.id)),
           !active.isFallback || selected?.isFallback != false {
            return active
        }
        return selected
    }

    func reselectProfileForNetwork(edited: UUID? = nil) {
        guard settings.switchProfilesAutomatically, networkReported, scheduledProfileID == nil else { return }
        defer { confirmProfileForNetwork() }
        if let edited, edited != activeProfileID,
           let profile = profiles.first(where: { $0.id == edited }), !profile.isFallback,
           !profile.matches(network, networks: networks(of: profile.id)) { return }
        guard let p = profileForThisNetwork(among: profiles.filter(appliesHere)), p.id != activeProfileID else { return }
        if p.activatesWithVPN == true, activeProfile?.activatesWithVPN != true {
            profileBeforeVPN = activeProfileID
            profileBeforeVPNPlace = network
        }
        switchProfile(p.id)
        noticeProfileSwitch(to: p)
    }


    public func validate(_ rule: Rule) -> [String] { RuleValidator.validate(rule) }

    @discardableResult
    public func addRule(_ rule: Rule) -> Rule? {
        if let issue = validate(rule).first { fail("Can’t create the rule", issue); return nil }
        var r = rule
        r.sortOrder = (rules.filter { $0.groupID == r.groupID }.map(\.sortOrder).max() ?? -1) + 1
        rules.append(r)
        clearSyncDeletions(for: [r.id])
        persist(.rules([r]))
        pushConfiguration()
        return r
    }

    @discardableResult
    public func addCatchAllRule() -> Rule? {
        guard let g = defaultGroup else {
            fail("No rule group", "Create a rule group before adding a catch-all rule.")
            return nil
        }
        let condition = RuleCondition(app: .any, server: .any, port: .any, transport: .any, direction: .both)
        return addRule(Rule(name: "Catch-All",
                            notes: "Blocks everything no earlier rule allows. Add specific allow rules above this one.",
                            action: .deny, condition: condition, groupID: g.id))
    }

    public func updateRule(_ rule: Rule) { updateRules([rule]) }

    func updateRules(_ changes: [Rule]) {
        var next = rules
        var saved: [Rule] = []
        for rule in changes {
            guard let i = index(ofRule: rule.id) else { continue }
            if BuiltInRules.isBuiltIn(ruleID: rule.id), !BuiltInRules.sameBehaviour(rule, as: rules[i]) {
                fail(Self.builtInTitle, Self.builtInEditMessage); continue
            }
            if let issue = validate(rule).first { fail("Can’t save the rule", issue); continue }
            var updated = rule
            updated.modifiedAt = Date()
            next[i] = updated
            saved.append(updated)
        }
        guard !saved.isEmpty else { return }
        rules = next
        persist(.rules(saved))
        pushConfiguration()
    }

    @discardableResult
    public func deleteRule(_ id: UUID) -> Bool {
        guard rule(id: id) != nil else { return false }
        guard !BuiltInRules.isBuiltIn(ruleID: id) else { fail(Self.builtInTitle, Self.builtInDeleteMessage); return false }
        rules.removeAll { $0.id == id }
        if selectedRuleID == id { selectedRuleID = nil }
        recordSyncDeletions([id])
        persist(.deleteRules([id]))
        pushConfiguration()
        return true
    }

    @discardableResult
    public func duplicateRule(_ id: UUID) -> Rule? {
        guard var r = rule(id: id) else { return nil }
        r.id = UUID(); r.matchCount = 0; r.lastMatchedAt = nil; r.modifiedAt = nil; r.createdAt = Date()
        if !r.name.isEmpty { r.name += " copy" }
        return addRule(r)
    }

    public func toggleRule(_ id: UUID) {
        guard let i = rules.firstIndex(where: { $0.id == id }) else { return }
        rules[i].isEnabled.toggle()
        rules[i].modifiedAt = Date()
        persist(.rules([rules[i]]))
        pushConfiguration()
    }

    public func setRuleEnabled(_ id: UUID, _ enabled: Bool) { setRulesEnabled([id], enabled) }

    func setRulesEnabled(_ ids: [UUID], _ enabled: Bool) {
        var next = rules
        var saved: [Rule] = []
        for id in ids {
            guard let i = index(ofRule: id), next[i].isEnabled != enabled else { continue }
            next[i].isEnabled = enabled
            next[i].modifiedAt = Date()
            saved.append(next[i])
        }
        guard !saved.isEmpty else { return }
        rules = next
        persist(.rules(saved))
        pushConfiguration()
    }

    func deleteRules(_ ids: [UUID]) {
        if ids.contains(where: BuiltInRules.isBuiltIn(ruleID:)) { fail(Self.builtInTitle, Self.builtInDeleteMessage) }
        let gone = Set(ids.filter { index(ofRule: $0) != nil && !BuiltInRules.isBuiltIn(ruleID: $0) })
        guard !gone.isEmpty else { return }
        rules.removeAll { gone.contains($0.id) }
        if let selected = selectedRuleID, gone.contains(selected) { selectedRuleID = nil }
        recordSyncDeletions(gone)
        persist(.deleteRules(Array(gone)))
        pushConfiguration()
    }

    public func approveRule(_ id: UUID) { approveRules([id]) }

    private func approveRules(_ ids: [UUID]) {
        var next = rules
        var saved: [Rule] = []
        for id in ids {
            guard let i = index(ofRule: id), next[i].isUnapproved else { continue }
            next[i].isUnapproved = false
            saved.append(next[i])
        }
        guard !saved.isEmpty else { return }
        rules = next
        persist(.rules(saved))
    }

    public func approveAllUnapproved() { approveRules(rules.filter(\.isUnapproved).map(\.id)) }

    public func setRuleAction(_ id: UUID, _ action: RuleAction) {
        guard var r = rule(id: id) else { return }
        r.action = action
        updateRule(r)
    }

    public func moveRules(in group: RuleGroup, fromOffsets: IndexSet, toOffset: Int) {
        var ordered = rules(in: group)
        ordered.move(fromOffsets: fromOffsets, toOffset: toOffset)
        for (i, r) in ordered.enumerated() { if let idx = rules.firstIndex(where: { $0.id == r.id }) { rules[idx].sortOrder = i } }
        persist(.rules(ordered.compactMap { rule(id: $0.id) }))
    }

    public func moveRule(_ id: UUID, toGroup groupID: UUID) {
        guard var r = rule(id: id), group(id: groupID) != nil, r.groupID != groupID,
              !BuiltInRules.isBuiltIn(ruleID: id) else { return }
        r.groupID = groupID
        r.sortOrder = (rules.filter { $0.groupID == groupID }.map(\.sortOrder).max() ?? -1) + 1
        updateRule(r)
    }

    @discardableResult
    public func setDecision(_ action: RuleAction, for c: Connection) -> Rule? {
        let ref = c.app.ref()
        guard let server = serverForRule(c) else { return nil }
        let cond = RuleCondition(app: .app(ref), server: server, port: .single(c.servicePort), transport: .any,
                                 direction: c.direction == .incoming ? .incoming : .outgoing)
        let stored: Rule
        if var existing = rules.first(where: { $0.condition == cond && $0.lifetime == .forever && $0.action != .pass }) {
            existing.action = action
            updateRule(existing)
            stored = existing
        } else {
            guard let g = ruleGroup(forNewRuleOf: c.app) else { fail("No rule group", "Create a rule group first."); return nil }
            guard let added = addRule(Rule(action: action, condition: cond, groupID: g.id)) else { return nil }
            stored = added
        }
        ensureDecides(stored, for: ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface))
        reevaluateVerdictNow(ofFlow: c.id)
        return stored
    }


    var nextGroupColor: GroupColor {
        let used = Set(groups.map(\.color))
        return GroupColor.allCases.first { !used.contains($0) } ?? GroupColor.allCases[groups.count % GroupColor.allCases.count]
    }

    @discardableResult
    public func addGroup(name: String, color: GroupColor = .blue) -> RuleGroup {
        let g = RuleGroup(name: name, color: color, sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
        groups.append(g)
        persist(.groups([g]))
        if var p = activeProfile { p.enabledGroupIDs.insert(g.id); updateProfile(p) }
        return g
    }

    public func updateGroup(_ group: RuleGroup) {
        guard let i = groups.firstIndex(where: { $0.id == group.id }) else { return }
        groups[i] = group
        persist(.groups([group]))
        pushConfiguration()
    }

    @discardableResult
    public func deleteGroup(_ id: UUID) -> Bool {
        guard group(id: id) != nil else { return false }
        let doomed = rules.filter { $0.groupID == id }.map(\.id)
        rules.removeAll { $0.groupID == id }
        groups.removeAll { $0.id == id }
        for i in profiles.indices where profiles[i].enabledGroupIDs.remove(id) != nil { persist(.profiles([profiles[i]])) }
        recordSyncDeletions(doomed)
        persist(.deleteRules(doomed)); persist(.deleteGroup(id))
        pushConfiguration()
        return true
    }


    public var hasAppleServices: Bool {
        groups.contains { $0.id == AppleServices.groupID } || rules.contains { $0.condition.app == .appleServices }
    }

    public func acceptAppleServicesOffer() {
        appleServicesOfferPending = false
        if !hasAppleServices { insertAppleServices() }
        persist(.setting(StoreKey.appleServicesOffered, "1"))
        pushConfiguration()
    }

    public func declineAppleServicesOffer() {
        appleServicesOfferPending = false
        persist(.setting(StoreKey.appleServicesOffered, "1"))
    }

    func insertAppleServices() {
        let now = clock()
        let next = (groups.map(\.sortOrder).max() ?? -1) + 1
        add(AppleServices.group(sortOrder: next), rules: AppleServices.rules(createdAt: now), enabledIn: Set(profiles.map(\.id)))
        insertAppleICloud(isEnabled: true, enabledIn: Set(profiles.map(\.id)), createdAt: now)
        persist(.setting(StoreKey.appleServicesOffered, "1"))
    }

    func insertLocalDiscovery() {
        let next = (groups.map(\.sortOrder).max() ?? -1) + 1
        add(LocalDiscovery.group(sortOrder: next), rules: LocalDiscovery.rules(createdAt: clock()), enabledIn: Set(profiles.map(\.id)))
    }

    func replaceLegacyAppleServices() {
        guard let legacy = rules.first(where: AppleServices.isUntouchedLegacyRule),
              let old = group(id: legacy.groupID) else { return }
        let enabledIn = Set(profiles.filter { $0.enabledGroupIDs.contains(old.id) }.map(\.id))
        let now = clock()
        rules.removeAll { $0.id == legacy.id }
        if selectedRuleID == legacy.id { selectedRuleID = nil }
        persist(.deleteRules([legacy.id]))
        add(old, rules: AppleServices.rules(createdAt: now), enabledIn: [])
        insertAppleICloud(isEnabled: old.isEnabled, enabledIn: enabledIn, createdAt: now)
    }

    private func insertAppleICloud(isEnabled: Bool, enabledIn: Set<UUID>, createdAt: Date) {
        let existing = groups.first { $0.id == AppleServices.iCloudGroupID || $0.name == AppleServices.iCloudGroupName }
        var new = AppleServices.iCloudGroup(sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
        new.isEnabled = isEnabled
        add(existing ?? new, rules: AppleServices.iCloudRules(createdAt: createdAt), enabledIn: existing == nil ? enabledIn : [])
    }

    private func add(_ group: RuleGroup, rules new: [Rule], enabledIn profileIDs: Set<UUID>) {
        if !groups.contains(where: { $0.id == group.id }) {
            groups.append(group)
            persist(.groups([group]))
        }
        let held = rules.filter { $0.groupID == group.id }
        var next = (held.map(\.sortOrder).max() ?? -1) + 1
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

    public func setGroupEnabled(_ id: UUID, _ enabled: Bool) {
        guard var g = group(id: id) else { return }
        g.isEnabled = enabled
        updateGroup(g)
    }


    @discardableResult
    public func addAppGroup(name: String, members: [AppRef] = []) -> AppGroup {
        let members = members.map(\.unpinned)
        let g = AppGroup(name: name, members: members)
        appGroups.append(g)
        persist(.appGroups([g]))
        pushConfiguration()
        return g
    }

    public func updateAppGroup(_ group: AppGroup) {
        var group = group
        group.members = group.members.map(\.unpinned)
        guard let i = appGroups.firstIndex(where: { $0.id == group.id }) else { return }
        appGroups[i] = group
        persist(.appGroups([group]))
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
        let targeting = rules(targeting: group)
        if !targeting.isEmpty {
            guard deletingRules else { return false }
            let ids = Set(targeting.map(\.id))
            rules.removeAll { ids.contains($0.id) }
            if let selected = selectedRuleID, ids.contains(selected) { selectedRuleID = nil }
            persist(.deleteRules(Array(ids)))
        }
        appGroups.removeAll { $0.id == id }
        persist(.deleteAppGroup(id))
        pushConfiguration()
        return true
    }

    @discardableResult
    public func setAppWideDecision(_ action: RuleAction, for app: AppIdentity) -> Rule? {
        if var existing = appWideRule(for: app, action: action) {
            existing.action = action
            existing.isEnabled = true
            updateRule(existing)
            return existing
        }
        guard let g = ruleGroup(forNewRuleOf: app) else { fail("No rule group", "Create a rule group first."); return nil }
        let added = addRule(Rule(action: action, condition: appWideCondition(for: app, action: action), groupID: g.id))
        if action == .deny { placeOnTop(added) }
        return added
    }


    public enum ProfilePreset: Sendable { case standard, publicWiFi }

    @discardableResult
    public func addProfile(name: String, preset: ProfilePreset = .standard) -> Profile {
        var groupIDs = Set(groups.filter(\.isEnabled).map(\.id))
        if preset == .publicWiFi { groupIDs.remove(LocalDiscovery.groupID) }
        var p = Profile(name: name, symbolName: preset == .publicWiFi ? "wifi.exclamationmark" : "person.crop.circle",
                        incomingDefault: .deny, autoSwitch: false, enabledGroupIDs: groupIDs,
                        enabledBlocklistIDs: Set(blocklists.filter(\.isEnabled).map(\.id)),
                        sortOrder: (profiles.map(\.sortOrder).max() ?? -1) + 1)
        if preset == .publicWiFi { p.trustsLocalNetwork = false }
        profiles.append(p)
        persist(.profiles([p]))
        return p
    }

    public func releaseFallback(_ profileID: UUID) {
        guard let current = profiles.first(where: { $0.id == profileID }), current.isFallback,
              let next = profiles.filter({ $0.id != profileID })
                .min(by: { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.name < $1.name })
        else { return }
        var p = next
        p.isFallback = true
        updateProfile(p)
    }

    public func updateProfile(_ profile: Profile) {
        guard let i = profiles.firstIndex(where: { $0.id == profile.id }) else { return }
        var p = profile
        if profiles[i].isFallback { p.isFallback = true }
        let modeEdited = profiles[i].mode != p.mode
        let domainResolversEdited = profiles[i].dnsDomainResolvers != p.dnsDomainResolvers
        let switchingEdited = profiles[i].switching != p.switching
        profiles[i] = p
        persist(.profiles([p]))
        if p.isFallback {
            for j in profiles.indices where j != i && profiles[j].isFallback {
                profiles[j].isFallback = false
                persist(.profiles([profiles[j]]))
            }
        }
        if p.id == activeProfileID {
            if modeEdited { mode = p.mode; persist(.setting(StoreKey.mode, p.mode.rawValue)) }
            if domainResolversEdited { refreshDNSResolver() }
            pushConfiguration()
        }
        if switchingEdited { reselectProfileForNetwork(edited: p.id) }
    }

    public func deletionBlocker(for profile: Profile) -> String? {
        if profiles.count <= 1 { return "The last profile can’t be deleted." }
        if profile.id == activeProfileID { return "“\(profile.name)” is active. Activate another profile before deleting it." }
        if profile.isFallback { return "“\(profile.name)” is the fallback profile. Make another profile the fallback before deleting it." }
        return nil
    }

    @discardableResult
    public func duplicateProfile(_ id: UUID) -> Profile? {
        guard var p = profiles.first(where: { $0.id == id }) else { return nil }
        p.id = UUID(); p.name += " copy"; p.isFallback = false; p.autoSwitch = false
        p.sortOrder = (profiles.map(\.sortOrder).max() ?? -1) + 1
        profiles.append(p)
        persist(.profiles([p]))
        return p
    }

    @discardableResult
    public func deleteProfile(_ id: UUID) -> Bool {
        guard let profile = profiles.first(where: { $0.id == id }), deletionBlocker(for: profile) == nil else { return false }
        profiles.removeAll { $0.id == id }
        persist(.deleteProfile(id))
        if profileNetworks.removeValue(forKey: id) != nil { persistProfileNetworks() }
        return true
    }

    public func setGroup(_ groupID: UUID, enabled: Bool, in profileID: UUID) {
        guard var p = profiles.first(where: { $0.id == profileID }) else { return }
        if enabled { p.enabledGroupIDs.insert(groupID) } else { p.enabledGroupIDs.remove(groupID) }
        updateProfile(p)
    }

    public func setBlocklist(_ listID: UUID, enabled: Bool, in profileID: UUID) {
        guard var p = profiles.first(where: { $0.id == profileID }) else { return }
        if enabled { p.enabledBlocklistIDs.insert(listID) } else { p.enabledBlocklistIDs.remove(listID) }
        updateProfile(p)
    }

    public func addCurrentNetwork(to profileID: UUID) {
        guard let ssid = network.ssid, var p = profiles.first(where: { $0.id == profileID }), !p.wifiNetworks.contains(ssid) else { return }
        p.wifiNetworks.append(ssid)
        updateProfile(p)
    }


    public func setBlocklistInterval(_ id: UUID, _ interval: TimeInterval?) {
        guard let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].chosenInterval != interval else { return }
        blocklists[i].chosenInterval = interval
        persist(.blocklist(blocklists[i], withEntries: false))
    }

    public func setBlocklistMachine(_ id: UUID, _ machineID: String?) {
        guard let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].machineID != machineID else { return }
        blocklists[i].machineID = machineID
        persist(.blocklist(blocklists[i], withEntries: false))
        pushConfiguration()
    }

    public func toggleBlocklist(_ id: UUID) {
        guard let i = blocklists.firstIndex(where: { $0.id == id }) else { return }
        blocklists[i].status = blocklists[i].isEnabled ? .off : .on
        persist(.blocklist(blocklists[i], withEntries: false))
        noteVersionChange()
        pushConfiguration()
    }

    public func setBlocklistStatus(_ id: UUID, _ status: BlocklistStatus, by origin: ChangeOrigin = .user) {
        guard let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].status != status,
              permitsChange(by: origin, raisesProtection: status == .on) else { return }
        blocklists[i].status = status
        persist(.blocklist(blocklists[i], withEntries: false))
        auditLog?.append("blocklist status", "\(blocklists[i].name): \(status.rawValue)")
        noteVersionChange()
        pushConfiguration()
    }

    public func setBlocklistDNSAnswer(_ id: UUID, _ answer: BlocklistDNSAnswer?, by origin: ChangeOrigin = .user) {
        guard let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].dnsAnswer != answer,
              permitsChange(by: origin, raisesProtection: answer != .reportOnly) else { return }
        blocklists[i].dnsAnswer = answer
        persist(.blocklist(blocklists[i], withEntries: false))
        auditLog?.append("blocklist DNS answer", "\(blocklists[i].name): \(answer?.rawValue ?? "default")")
        noteVersionChange()
        refreshSinkholeIfNeeded()
    }

    @discardableResult
    public func importBlocklist(url: URL) async throws -> Blocklist {
        let name = url.lastPathComponent
        let path = Self.normalizedPath(url.path)
        let parsed = try await Task.detached(priority: .userInitiated) { () throws -> BlocklistParser.Result in
            let values = try url.resourceValues(forKeys: [.fileSizeKey])
            if let size = values.fileSize, size > BlocklistParser.maxBytes { throw CocoaError(.fileReadTooLarge) }
            let data = try Data(contentsOf: url)
            return BlocklistParser.parse(String(decoding: data, as: UTF8.self))
        }.value
        if parsed.isOverLimit {
            throw NSError(domain: "io.github.usenetj23.engf", code: 4, userInfo: [NSLocalizedDescriptionKey: "“\(name)” has more than \(BlocklistParser.maxEntries.formatted()) entries."])
        }
        guard !parsed.entries.isEmpty else {
            throw NSError(domain: "io.github.usenetj23.engf", code: 1, userInfo: [NSLocalizedDescriptionKey: "“\(name)” has no valid domains, addresses or ranges."])
        }
        if let i = blocklists.firstIndex(where: { if case .imported(let p) = $0.source { Self.normalizedPath(p) == path } else { false } }) {
            blocklists[i].entries = parsed.entries
            blocklists[i].updatedAt = Date()
            blocklists[i].skippedLines = parsed.rejectedLines
            persist(.blocklist(blocklists[i], withEntries: true))
            pushConfiguration()
            return blocklists[i]
        }
        var list = Blocklist(name: name, summary: "A plain-text list you imported. eNGF reads it as data only: one domain, address or range per line. eNGF reads the file again when it changes.",
                             source: .imported(path: path), entries: parsed.entries, updatedAt: Date(),
                             sortOrder: (blocklists.map(\.sortOrder).max() ?? -1) + 1)
        list.skippedLines = parsed.rejectedLines
        blocklists.append(list)
        if var p = activeProfile { p.enabledBlocklistIDs.insert(list.id); updateProfile(p) }
        persist(.blocklist(list, withEntries: true))
        pushConfiguration()
        return list
    }

    private static func normalizedPath(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
    }

    public func exportBlocklist(_ id: UUID, to url: URL) throws {
        guard let list = blocklists.first(where: { $0.id == id }) else {
            throw NSError(domain: "io.github.usenetj23.engf", code: 2, userInfo: [NSLocalizedDescriptionKey: "The list no longer exists."])
        }
        try (list.entries.map(\.value).joined(separator: "\n") + "\n").write(to: url, atomically: true, encoding: .utf8)
    }

    public func removeBlocklist(_ id: UUID) {
        guard blocklists.first(where: { $0.id == id })?.isBuiltIn != true else { return }
        if blocklists.contains(where: { $0.id == id && $0.feedAuth != nil }) { feedCredentials.removeAPIKey(for: id) }
        blocklists.removeAll { $0.id == id }
        discardStagedUpdate(id)
        for i in profiles.indices where profiles[i].enabledBlocklistIDs.remove(id) != nil { persist(.profiles([profiles[i]])) }
        if selectedBlocklistID == id { selectedBlocklistID = nil }
        persist(.deleteBlocklist(id))
        pushConfiguration()
    }


    @discardableResult
    public func resolveAlert(_ alert: PendingAlert, decision: AlertDecision) async -> Rule? {
        if answeredTestAlert(alert, decision: decision) { return nil }
        var created: Rule?
        let answered = alertQueue?.resolve(alert) ?? [alert]
        let repinned = decision.action == .allow ? repinChangedProgramRules(for: alert.app) : []
        let settled = !repinned.isEmpty && evaluate(alert.request).map { $0.action == decision.action && $0.isExplicit } == true
        if !settled, let g = group(forAnswer: decision, to: alert.app), let rule = decision.makeRule(for: alert, groupID: g.id) {
            var made = rule
            if settings.markAutoRulesUnapproved { made.isUnapproved = true }
            var request = alert.request
            if let starter = decision.starter, let path = starter.path {
                request.app.responsible = ResponsibleApp(name: starter.name, bundleID: starter.bundleID, path: path,
                                                         signing: AppIdentityResolver().identity(executablePath: path).signing)
            }
            created = addRule(made)
            ensureDecides(created, for: request)
        }
        if decision.remember == .untilQuit { for a in answered { if let pid = a.pid { watchProcess(pid, of: a.app) } } }
        dropAnsweredSuggestions()
        guard let backend else { return created }
        for a in held(answered) { await backend.resolve(alert: a, decision: decision) }
        return created
    }

    public func resolveAllAlerts(decision: AlertDecision) async {
        let queued = pendingAlerts
        guard !queued.isEmpty else { return }
        var answered: [PendingAlert] = []
        var made: [Rule] = []
        let now = Date()
        for alert in queued {
            if answeredTestAlert(alert, decision: decision) { continue }
            answered += alertQueue?.resolve(alert) ?? [alert]
            if decision.action == .allow, !repinChangedProgramRules(for: alert.app).isEmpty,
               evaluate(alert.request).map({ $0.action == decision.action && $0.isExplicit }) == true { continue }
            guard let g = group(forAnswer: decision, to: alert.app), var rule = decision.makeRule(for: alert, groupID: g.id, now: now) else { continue }
            if settings.markAutoRulesUnapproved { rule.isUnapproved = true }
            let same: (Rule) -> Bool = { $0.action == rule.action && $0.condition == rule.condition && $0.lifetime == rule.lifetime }
            guard !made.contains(where: same), !rules.contains(where: same), validate(rule).isEmpty else { continue }
            made.append(rule)
        }
        if !made.isEmpty {
            var last: [UUID: Int] = [:]
            for i in made.indices {
                let group = made[i].groupID
                let next = (last[group] ?? rules.filter { $0.groupID == group }.map(\.sortOrder).max() ?? -1) + 1
                made[i].sortOrder = next
                last[group] = next
            }
            rules.append(contentsOf: made)
            persist(.rules(made))
            pushConfiguration()
            for rule in made {
                if let alert = answered.first(where: { decision.makeRule(for: $0, groupID: rule.groupID, now: now)?.condition == rule.condition }) {
                    ensureDecides(rule, for: alert.request)
                }
            }
        }
        if decision.remember == .untilQuit { for a in answered { if let pid = a.pid { watchProcess(pid, of: a.app) } } }
        dropAnsweredSuggestions()
        guard let backend else { return }
        for a in held(answered) { await backend.resolve(alert: a, decision: decision) }
    }

    public func quickResolve(_ alert: PendingAlert, _ action: RuleAction) async {
        var d = AlertDecision(action: action, serverScope: settings.defaultAlertScope, portScope: .one, remember: settings.defaultAlertRemember)
        if d.remember == .once { d.remember = .forever }
        await resolveAlert(alert, decision: d)
    }

    func answerAlert(_ alert: PendingAlert, savedRuleAction action: RuleAction) {
        guard action != .ask, pendingAlerts.contains(where: { $0.id == alert.id }) else { return }
        let answered = alertQueue?.resolve(alert) ?? []
        guard let backend else { return }
        let decision = AlertDecision(action: action)
        let waiting = held(answered)
        Task { for a in waiting { await backend.resolve(alert: a, decision: decision) } }
    }

    public func showPendingAlerts() {
        guard !pendingAlerts.isEmpty else { return }
        alertPanelRequest += 1
    }

    public func showAlert(_ id: UUID) {
        alertQueue?.show(id)
        showPendingAlerts()
    }

    public func showNextAlert() { alertQueue?.showNext() }
    public func showPreviousAlert() { alertQueue?.showPrevious() }


    public func presentNewRuleEditor(for connection: Connection? = nil) {
        newRuleAnchor = nil
        guard let g = connection.flatMap({ ruleGroup(forNewRuleOf: $0.app) }) ?? defaultGroup else { fail("No rule group", "Create a rule group first."); return }
        var rule = Rule(action: .allow, condition: RuleCondition(), groupID: g.id)
        var context: String?
        if let c = connection {
            rule = connectionRule(.allow, for: c, groupID: g.id) ?? rule
            context = "From the connection to \(c.endpoint.displayHost)"
        }
        openRuleEditor(RuleEditorRequest(rule: rule, isNew: true, context: context))
    }

    public func presentNewRuleEditor(for alert: PendingAlert, decision: AlertDecision? = nil) {
        guard let g = ruleGroup(forNewRuleOf: alert.app) else { fail("No rule group", "Create a rule group first."); return }
        let d = decision ?? AlertDecision(action: .allow, serverScope: settings.defaultAlertScope, portScope: .one, remember: .forever)
        let rule = d.makeRule(for: alert, groupID: g.id)
            ?? Rule(action: d.action, condition: RuleCondition(app: .app(alert.app.ref()), server: .host(alert.endpoint.displayHost), port: .single(alert.endpoint.servicePort(alert.direction))), groupID: g.id)
        openRuleEditor(RuleEditorRequest(rule: rule, isNew: true, context: "From the connection to \(alert.endpoint.displayHost)", alert: alert))
    }

    public func presentNewRuleEditor(forApp app: AppIdentity) {
        guard let g = ruleGroup(forNewRuleOf: app) else { fail("No rule group", "Create a rule group first."); return }
        let rule = Rule(action: .allow, condition: RuleCondition(app: .app(app.ref()), direction: .outgoing), groupID: g.id)
        openRuleEditor(RuleEditorRequest(rule: rule, isNew: true, context: "For \(app.name)"))
    }

    func presentNewRuleEditor(blockingCountry code: String, name: String) {
        guard let g = defaultGroup else { fail("No rule group", "Create a rule group first."); return }
        let rule = Rule(action: .deny, condition: RuleCondition(direction: .outgoing, geo: .countries([code])), groupID: g.id)
        openRuleEditor(RuleEditorRequest(rule: rule, isNew: true, context: "For connections to \(name)"))
    }

    public func presentRuleEditor(editing rule: Rule) {
        guard !BuiltInRules.isBuiltIn(ruleID: rule.id) else { fail(Self.builtInTitle, Self.builtInEditMessage); return }
        openRuleEditor(RuleEditorRequest(rule: rule, isNew: false, context: nil))
    }

    func openRuleEditor(_ request: RuleEditorRequest) {
        ruleEditorRequest = request
        ruleEditorOpener?()
    }

    @discardableResult
    public func commitRuleEditor(_ request: RuleEditorRequest) -> Bool {
        if !validate(request.rule).isEmpty { return false }
        if request.isNew {
            guard addRule(request.rule) != nil else { return false }
            if let anchor = newRuleAnchor {
                if ruleSeparators.contains(where: { $0.id == anchor }) {
                    assign([request.rule.id], toSeparator: anchor)
                } else if rule(id: anchor) != nil {
                    moveInOrder([request.rule.id], before: anchor, separator: section(anchor))
                }
            }
        } else {
            updateRule(request.rule)
        }
        newRuleAnchor = nil
        selectedRuleID = request.rule.id
        ruleEditorRequest = nil
        if let alert = request.alert { answerAlert(alert, savedRuleAction: request.rule.action) }
        return true
    }

    public func dismissRuleEditor() {
        ruleEditorRequest = nil
        newRuleAnchor = nil
    }


    public func select(_ route: Route) {
        if self.route != route { searchText = "" }
        self.route = route
        rememberRoute()
    }

    func rememberRoute() { UserDefaults.standard.set(route.rawValue, forKey: AppModel.lastRouteKey) }

    public func navigate(to route: Route, search: String = "") {
        if self.route != route || !search.isEmpty { searchText = search }
        if route == .networkMonitor && !search.isEmpty { monitorFilter = MonitorFilter() }
        monitorFocusApp = nil
        monitorFocusSeparator = nil
        monitorFocusRule = nil
        applicationsGroupID = nil
        self.route = route
        rememberRoute()
        windowOpener?()
    }

    public func showInMonitor(_ c: Connection) {
        selectedConnectionID = c.id
        navigate(to: .networkMonitor, search: c.endpoint.displayHost)
    }

    public func showDeniedInMonitor() {
        monitorFilter = MonitorFilter()
        monitorFilter.decision = .denied
        if !connectionsInRange(monitorRange).contains(where: \.isDenied), let denied = connections.first(where: \.isDenied),
           let wider = TrafficRange.monitorRanges.first(where: { $0.duration >= Date().timeIntervalSince(denied.lastSeen) }) {
            monitorRange = wider
        }
        navigate(to: .networkMonitor)
        searchText = ""
    }

    public func appDidQuit(appID: String) {
        let doomed = rules.filter { r in
            guard r.lifetime == .untilQuit, case .app(let ref) = r.condition.app else { return false }
            return ref.bundleID == appID || ref.path == appID || ref.path == VersionedPath.pattern(for: appID)
                && ref.path != nil
        }
        guard !doomed.isEmpty else { return }
        let ids = Set(doomed.map(\.id))
        rules.removeAll { ids.contains($0.id) }
        persist(.deleteRules(Array(ids)))
        pushConfiguration()
    }


    private func noteKey(_ ref: AppRef) -> String { ref.bundleID ?? ref.path ?? ref.name }

    public func note(for ref: AppRef) -> String { settings.appNotes[noteKey(ref)] ?? "" }

    public func setNote(_ note: String, for ref: AppRef) {
        updateSettings { $0.appNotes[noteKey(ref)] = note.isEmpty ? nil : note }
    }

    public func updateSettings(by origin: ChangeOrigin = .app, _ change: (inout AppSettings) -> Void) {
        var updated = settings
        change(&updated)
        guard updated != settings else { return }
        guard permitsChange(by: origin) else { return }
        if updated.launchAtLogin != settings.launchAtLogin { updated.launchAtLogin = applyLoginItem(updated.launchAtLogin) }
        guard updated != settings else { return }
        if updated.settingsEditingProtected && !settings.settingsEditingProtected { settingsUnlocked = true }
        if updated.showLocations != settings.showLocations {
            dataVersion &+= 1
            if !updated.showLocations && monitorGrouping == .countries { monitorGrouping = .apps }
        }
        let alertsSwitchedOff = settings.showAlerts && !updated.showAlerts
        let allowancesChanged = updated.allowIncomingFromLocalNetwork != settings.allowIncomingFromLocalNetwork
            || updated.alertTimeout != settings.alertTimeout || updated.allowUnanswered != settings.allowUnanswered
            || updated.readServerNames != settings.readServerNames || updated.localRanges != settings.localRanges
            || updated.encryptSavedConfiguration != settings.encryptSavedConfiguration
            || updated.helpersAnyProgram != settings.helpersAnyProgram || updated.vpnKillSwitch != settings.vpnKillSwitch
            || updated.routingEnabled != settings.routingEnabled || updated.callModeOn != settings.callModeOn
            || updated.callModeApps != settings.callModeApps || updated.appLimits != settings.appLimits
            || updated.dataLimitWarningPercent != settings.dataLimitWarningPercent
            || updated.inspectionEnabled != settings.inspectionEnabled || updated.intrusionDetection != settings.intrusionDetection
            || updated.intrusionPrevention != settings.intrusionPrevention
            || updated.inspectionCatalogRules != settings.inspectionCatalogRules
            || updated.inspectionUsesImportedRules != settings.inspectionUsesImportedRules
            || updated.inspectionDropRules != settings.inspectionDropRules
            || updated.inspectionExemptApps != settings.inspectionExemptApps
            || updated.inspectionBlocksMismatch != settings.inspectionBlocksMismatch
            || updated.inspectionBlocksWeakTls != settings.inspectionBlocksWeakTls
            || updated.keepsEvidence != settings.keepsEvidence || updated.recordsTlsPosture != settings.recordsTlsPosture
            || updated.switchProfilesAutomatically != settings.switchProfilesAutomatically
        let homeSourceChanged = updated.homeLocationSource != settings.homeLocationSource
        let dnsChanged = updated.dnsProtectionEnabled != settings.dnsProtectionEnabled
            || updated.dnsUpstreamURL != settings.dnsUpstreamURL
            || updated.dnsAppResolvers != settings.dnsAppResolvers
            || updated.dnsBlockedSuffixes != settings.dnsBlockedSuffixes
            || updated.dnsOverrides != settings.dnsOverrides
            || updated.dnsBlockedTypes != settings.dnsBlockedTypes
            || updated.dnsSinkholeAddress != settings.dnsSinkholeAddress
            || updated.dnsSinkholeBlocklists != settings.dnsSinkholeBlocklists
        let tripwiresChanged = updated.tripwireCanariesEnabled != settings.tripwireCanariesEnabled
            || updated.tripwireCanaryLocation != settings.tripwireCanaryLocation
            || updated.honeyPortEnabled != settings.honeyPortEnabled
            || updated.spoofDetectionEnabled != settings.spoofDetectionEnabled
        let before = settings
        settings = updated
        if origin != .app { noteConfigurationChange(.settings) }
        if settingsUnlocked, updated.settingsEditingProtected,
           updated.lockAfterMinutes != before.lockAfterMinutes || updated.lockHidesContent != before.lockHidesContent
            || !before.settingsEditingProtected { scheduleRelock() }
        if allowancesChanged { pushConfiguration() }
        if homeSourceChanged { syncHomeLocator() } else { refreshHomeLocation() }
        if tripwiresChanged { applyTripwireSettings() }
        if updated.switchProfilesAutomatically, !before.switchProfilesAutomatically { reselectProfileForNetwork() }
        if dnsChanged { refreshDNSResolver() }
        syncControlServer()
        if updated.syslogTarget != before.syslogTarget || updated.syslogTransport != before.syslogTransport
            || updated.syslogPinnedSHA256 != before.syslogPinnedSHA256 { syncSyslog() }
        else if updated.syslogAuditRecords != before.syslogAuditRecords || updated.syslogFormat != before.syslogFormat { syncAuditForwarding() }
        if alertsSwitchedOff, let queue = alertQueue {
            releaseUnasked(queue.alerts.flatMap { queue.resolve($0) })
        }
        persistSettings(replacing: before)
        onSettingsChanged?(settings)
    }

    private func applyLoginItem(_ on: Bool) -> Bool {
        do { try loginItem.setEnabled(on) }
        catch {
            fail(on ? "Couldn’t open eNGF at login" : "Couldn’t remove eNGF from login items", error.localizedDescription)
        }
        loginItemStatus = loginItem.status
        return loginItemStatus.isOn
    }

    public func syncLoginItem() {
        loginItemStatus = loginItem.status
        guard settings.launchAtLogin != loginItemStatus.isOn else { return }
        settings.launchAtLogin = loginItemStatus.isOn
        persistSettings(replacing: settings)
    }

    public var geoIPFolderURL: URL {
        Store.defaultURL().deletingLastPathComponent().appendingPathComponent("GeoIP", isDirectory: true)
    }

    public func revealGeoIPFolder() {
        let folder = geoIPFolderURL
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            NSWorkspace.shared.open(folder)
        } catch {
            fail("Couldn’t open the GeoIP folder", error.localizedDescription)
        }
    }

    public func requestWiFiNameAccess() { networkWatcher?.requestAccess() }

    public func openLocationPrivacySettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") { NSWorkspace.shared.open(url) }
    }

    public func openLoginItemSettings() { loginItem.openSystemSettings() }

    public func clearHistory() {
        flows.removeAll(); dirtyFlowIDs.removeAll(); connections = []; isTotalled = false
        ledger.removeAll()
        flowTraffic.removeAll(); flowTrafficSince = nil; flowCountsSince = nil; accumulatedByFlow.removeAll(); accumulatedOpenings.removeAll()
        persist(.setting(StoreKey.flowTrafficSince, ""))
        persist(.setting(StoreKey.flowCountsSince, ""))
        tlsPosture.removeAll(); tlsPostureRevision &+= 1
        pendingLog.removeAll(); logRevision &+= 1
        pendingRuleMatches.removeAll(); pendingBlocklistMatches.removeAll()
        for i in blocklists.indices { blocklists[i].blockedToday = 0; dirtyBlocklistIDs.insert(blocklists[i].id) }
        for i in rules.indices { rules[i].matchCount = 0; rules[i].lastMatchedAt = nil; dirtyRuleIDs.insert(rules[i].id) }
        selectedConnectionID = nil
        persist(.clearHistory)
        threatVerdicts = [:]
        threatIntelCache.forgetVerdicts()
        if let data = try? JSONEncoder().encode(threatIntelCache) {
            persist(.setting(StoreKey.threatIntelCache, String(decoding: data, as: UTF8.self)))
        }
    }

    public func removeFromHistory(_ removed: [Connection]) {
        let ids = Set(removed.map(\.id))
        guard !ids.isEmpty else { return }
        for id in ids { flows[id] = nil; accumulatedByFlow[id] = nil; accumulatedOpenings[id] = nil }
        flowTraffic.remove(ids: Array(ids))
        dirtyFlowIDs.subtract(ids)
        pendingLog.removeAll { ids.contains($0.connectionID) }
        logRevision &+= 1
        if let selected = selectedConnectionID, ids.contains(selected) { selectedConnectionID = nil }
        rebuildConnections()
        persist(.deleteHistory(removed))
    }

    public func exportRulesJSON(withStatistics: Bool = true, only: Set<UUID>? = nil) throws -> Data {
        var exportable = rules.filter { !$0.lifetime.endsWithSession && only?.contains($0.id) != false }
        if !withStatistics {
            exportable = exportable.map { var r = $0; r.matchCount = 0; r.lastMatchedAt = nil; return r }
        }
        let ids = Set(exportable.map(\.id))
        let order = evaluationOrder?.filter { id in ids.contains(id) || blocklists.contains { $0.id == id } }
        let names = order.map { order in
            Dictionary(uniqueKeysWithValues: blocklists.filter { order.contains($0.id) }.map { ($0.id.uuidString, $0.name) })
        }
        let used = Set(exportable.flatMap(\.objectIDs))
        let usedSchedules = Set(exportable.compactMap(\.scheduleID))
        let whole = only == nil
        return try RulesArchive(groups: whole ? groups : groups.filter { g in exportable.contains { $0.groupID == g.id } },
                                rules: exportable,
                                appGroups: whole ? appGroups : appGroups.filter { used.contains($0.id) },
                                hostGroups: whole ? hostGroups : hostGroups.filter { used.contains($0.id) },
                                portGroups: whole ? portGroups : portGroups.filter { used.contains($0.id) },
                                separators: whole ? archivedSeparators(rules: ids) : [], order: order, listNames: names,
                                schedules: schedules.filter { whole ? !scheduleUses($0.id).isEmpty : usedSchedules.contains($0.id) }).encoded()
    }

    @discardableResult
    public func importRules(from data: Data, mode importMode: RulesImportMode = .merge) throws -> RulesImportSummary {
        let archive = try RulesArchive.decode(data)
        var summary = RulesImportSummary(addedRules: 0, skippedRules: 0, addedGroups: 0)
        var importedRules = archive.rules
        addMissingSchedules(archive.schedules ?? [])
        switch importMode {
        case .replace:
            let previousGroupIDs = Set(groups.map(\.id))
            groups = archive.groups.enumerated().map { var g = $1; g.sortOrder = $0; return g }
            rules = importedRules
            appGroups = archive.appGroups
            hostGroups = archive.hostGroups ?? []
            persistHostGroups()
            portGroups = archive.portGroups ?? []
            persistPortGroups()
            let importedIDs = Set(groups.map(\.id))
            for var p in profiles {
                let kept = p.enabledGroupIDs.intersection(importedIDs)
                p.enabledGroupIDs = kept.union(importedIDs.subtracting(previousGroupIDs))
                updateProfile(p)
            }
            persist(.replaceRules(groups: groups, rules: rules))
            persist(.appGroups(appGroups))
            summary.addedRules = rules.count; summary.addedGroups = groups.count
            summary.evaluationNote = restoreLayout(from: archive)
        case .merge:
            var idMap: [UUID: UUID] = [:]
            var addedGroupIDs: Set<UUID> = []
            for g in archive.groups {
                if let existing = groups.first(where: { $0.id == g.id || $0.name == g.name }) { idMap[g.id] = existing.id }
                else {
                    var n = g; n.sortOrder = (groups.map(\.sortOrder).max() ?? -1) + 1
                    groups.append(n); idMap[g.id] = n.id; summary.addedGroups += 1
                    addedGroupIDs.insert(n.id)
                    persist(.groups([n]))
                    if var p = activeProfile { p.enabledGroupIDs.insert(n.id); updateProfile(p) }
                }
            }
            let known = Set(rules.map(\.id))
            importedRules = importedRules.compactMap { r in
                if known.contains(r.id) { summary.skippedRules += 1; return nil }
                var n = r; n.groupID = idMap[r.groupID] ?? r.groupID; return n
            }
            for g in archive.appGroups where !appGroups.contains(where: { $0.id == g.id }) { appGroups.append(g); persist(.appGroups([g])) }
            let added = (archive.hostGroups ?? []).filter { g in !hostGroups.contains { $0.id == g.id } }
            if !added.isEmpty {
                hostGroups += added
                persistHostGroups()
            }
            let addedPorts = (archive.portGroups ?? []).filter { g in !portGroups.contains { $0.id == g.id } }
            if !addedPorts.isEmpty {
                portGroups += addedPorts
                persistPortGroups()
            }
            var nextPlace: [UUID: Int] = [:]
            for r in rules { nextPlace[r.groupID] = max(nextPlace[r.groupID] ?? 0, r.sortOrder + 1) }
            let appended = importedRules.map { rule in
                var r = rule
                r.sortOrder = nextPlace[r.groupID] ?? 0
                nextPlace[r.groupID] = r.sortOrder + 1
                return r
            }
            rules += appended
            summary.addedRules += appended.count
            persist(.rules(appended))
            summary.evaluationNote = mergeLayout(from: archive, added: Set(importedRules.map(\.id)),
                                                 addedGroups: addedGroupIDs, groupIDs: idMap)
        }
        clearSyncDeletions(for: rules.map(\.id))
        pushConfiguration()
        return summary
    }
}

public struct RuleFileImportSummary: Sendable {
    public var addedRules: Int
    public var addedBlocklists: Int
    public var updatedBlocklists: Int
    public var listEntries: Int
    public var skippedRules: Int
    public var addedGroups: Int
    public var warnings: [String]

    public init(addedRules: Int = 0, addedBlocklists: Int = 0, updatedBlocklists: Int = 0,
                listEntries: Int = 0, skippedRules: Int = 0, addedGroups: Int = 0, warnings: [String] = []) {
        self.addedRules = addedRules; self.addedBlocklists = addedBlocklists
        self.updatedBlocklists = updatedBlocklists; self.listEntries = listEntries
        self.skippedRules = skippedRules; self.addedGroups = addedGroups; self.warnings = warnings
    }
}

extension AppModel {

    @discardableResult
    public func importRuleFile(from data: Data) throws -> RuleFileImportSummary {
        try importRuleFile(try RuleFileImport.parse(data))
    }

    @discardableResult
    public func importRuleFile(_ result: RuleFileImport.Result) throws -> RuleFileImportSummary {
        var summary = RuleFileImportSummary(skippedRules: result.skippedRules, warnings: result.warnings)

        let importsDir = (store.url?.deletingLastPathComponent() ?? Store.defaultURL().deletingLastPathComponent())
            .appendingPathComponent("imports", isDirectory: true)
        let writeFiles = store.url != nil
        if writeFiles {
            try FileManager.default.createDirectory(at: importsDir, withIntermediateDirectories: true)
        }
        for lb in result.blocklists where !lb.entries.isEmpty {
            let fileURL = importsDir.appendingPathComponent(Self.safeListFileName(lb.name))
            if writeFiles {
                try lb.entries.map(\.value).joined(separator: "\n").write(to: fileURL, atomically: true, encoding: .utf8)
            }
            if let idx = blocklists.firstIndex(where: { $0.source == .imported(path: fileURL.path) }) {
                blocklists[idx].entries = lb.entries
                blocklists[idx].updatedAt = Date()
                persist(.blocklist(blocklists[idx], withEntries: true))
                summary.updatedBlocklists += 1
            } else {
                var list = Blocklist(name: lb.name, summary: "Imported from a rule file",
                                     source: .imported(path: fileURL.path), entries: lb.entries)
                list.sortOrder = (blocklists.map(\.sortOrder).max() ?? -1) + 1
                blocklists.append(list)
                persist(.blocklist(list, withEntries: true))
                if var p = activeProfile { p.enabledBlocklistIDs.insert(list.id); updateProfile(p) }
                summary.addedBlocklists += 1
            }
            summary.listEntries += lb.entries.count
        }

        let group: RuleGroup
        if let existing = groups.first(where: { $0.name == result.group.name }) {
            group = existing
        } else {
            var g = result.group
            g.sortOrder = (groups.map(\.sortOrder).max() ?? -1) + 1
            groups.append(g)
            persist(.groups([g]))
            if var p = activeProfile { p.enabledGroupIDs.insert(g.id); updateProfile(p) }
            group = g
            summary.addedGroups = 1
        }

        struct RuleIdentity: Hashable { let action: RuleAction; let condition: RuleCondition; let isEnabled: Bool; let isPriority: Bool }
        var known = Set(rules.filter { $0.groupID == group.id }
            .map { RuleIdentity(action: $0.action, condition: $0.condition, isEnabled: $0.isEnabled, isPriority: $0.isPriority) })
        var nextSort = (rules.filter { $0.groupID == group.id }.map(\.sortOrder).max() ?? -1) + 1
        var newRules: [Rule] = []
        for var r in result.rules {
            r.groupID = group.id
            if let issue = validate(r).first {
                summary.skippedRules += 1
                summary.warnings.append("\(r.title(appGroups: appGroups)): \(issue): skipped")
                continue
            }
            guard known.insert(RuleIdentity(action: r.action, condition: r.condition, isEnabled: r.isEnabled, isPriority: r.isPriority)).inserted else {
                summary.skippedRules += 1; continue
            }
            r.sortOrder = nextSort; nextSort += 1
            newRules.append(r)
        }
        rules.append(contentsOf: newRules)
        persist(.rules(newRules))
        summary.addedRules = newRules.count
        pushConfiguration()
        return summary
    }

    static func safeListFileName(_ name: String) -> String {
        let slug = name.lowercased()
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: "-")
        return (slug.isEmpty ? "imported-list" : slug) + ".txt"
    }
}
