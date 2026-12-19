import Foundation
import ENGFCore
import os

extension AppModel {
    func load() async {
        let foundAtLaunch = await readSetupAtLaunch()
        do {
            try await restoreFromStore()
        } catch {
            log.error("the store could not be read: \(String(describing: error), privacy: .public)")
            storeUnreadable = true
            persistenceClosed = true
            lastError = ModelError(title: "eNGF could not read its data",
                                   message: "\(error.localizedDescription) Nothing was changed, and the network filter keeps the rules it last received. Quit eNGF and open it again, or restore a backup.")
            bootstrapDefaults()
        }
        isLoaded = true
        observeRuleChange()
        reconcileOrder()
        auditRules()
        syncControlServer()
        watchScreenLock()
        syncSyslog()
        restoreTamperSigns()
        loadConfigurationVersions()
        if !storeUnreadable { checkChangesWhileClosed(foundAtLaunch) }
    }

    private func restoreFromStore() async throws {
        settings = try await store.loadAppSettings()
        hasReadSettings = true
        ensureInstallationID()
        restoreSecrets()
        refreshHomeLocation()
        let historyDays = Double(max(1, settings.historyRetentionDays))
        let snapshot = try await store.loadSnapshot(connectionsSince: Date().addingTimeInterval(-historyDays * 86_400))
        let freshInstall = snapshot.groups.isEmpty && snapshot.rules.isEmpty && snapshot.profiles.isEmpty && snapshot.skippedRows == 0
        rowsSkippedAtLoad = snapshot.skippedRows > 0
        if rowsSkippedAtLoad {
            lastError = ModelError(title: "Some saved items could not be read",
                                   message: "\(snapshot.skippedRows) saved rules, groups or profiles could not be read and are left out. They stay in the database unchanged.")
        }
        isFreshInstall = freshInstall
        restoreConfiguration(snapshot)
        try await restoreHistory(snapshot)
        try await restoreSwitches()
        try await restoreKeptState()
        bootstrapDefaults(freshInstall: freshInstall)
        replaceLegacyAppleServices()
        if let cache = try await stored(ThreatIntelCache.self, StoreKey.threatIntelCache) {
            threatIntelCache = cache
            threatVerdicts = cache.verdicts
        }
        try await restoreOffers(freshInstall: freshInstall)
        refreshTrackerList()
        resetDailyCounters(now: clock())
        refreshConnections()
        if let ended = try? await stored([Rule].self, StoreKey.endedRules) { endedRules = ended }
        await purgeSessionRules()
        await pinTeamlessAppRefs()
        refreshDNSResolver()
        refreshRouting()
        syncCaptureAccess()
    }

    private func stored<Value: Decodable>(_ type: Value.Type, _ key: String) async throws -> Value? {
        guard let json = try await store.setting(key) else { return nil }
        return try? JSONDecoder().decode(Value.self, from: Data(json.utf8))
    }

    private func restoreConfiguration(_ snapshot: StoreSnapshot) {
        groups = snapshot.groups
        rules = snapshot.rules
        appGroups = snapshot.appGroups
        profiles = snapshot.profiles
        blocklists = snapshot.blocklists
        restoreFeedCredentials()
    }

    private func restoreHistory(_ snapshot: StoreSnapshot) async throws {
        flows.removeAll()
        for saved in snapshot.connections where flows[saved.id] == nil {
            flows[saved.id] = saved.endedAtQuit
        }
        var restored = TrafficLedger()
        restored.load(rows: snapshot.trafficRows)
        ledger = restored
        flowTraffic.removeAll()
        flowTraffic.load(try await store.flowRows())
        flowTrafficSince = try await savedDate(StoreKey.flowTrafficSince)
        flowCountsSince = try await savedDate(StoreKey.flowCountsSince)
        for app in try await store.loadApps() { ledger.registerApp(app) }
        _ = ledger.takeChangedApps()
        Task(priority: .utility) { [store] in
            do { try await store.fillConnectionColumns() }
            catch { Logger(subsystem: "io.github.usenetj23.engf.app", category: "store").notice("history columns not filled: \(error.localizedDescription, privacy: .public)") }
        }
        for connection in snapshot.connections { ledger.registerApp(connection.app) }
    }

    private func savedDate(_ key: String) async throws -> Date? {
        try await store.setting(key).flatMap(Double.init).map(Date.init(timeIntervalSince1970:))
    }

    private func restoreSwitches() async throws {
        if let saved = try await store.setting(StoreKey.mode).flatMap(OperatingMode.init(rawValue:)) { mode = saved }
        if let id = try await store.setting(StoreKey.activeProfileID).flatMap(UUID.init(uuidString:)),
           profiles.contains(where: { $0.id == id }) { activeProfileID = id }
        filterEnabled = try await store.setting(StoreKey.filterEnabled) != Self.flag(false)
        monitorOnly = try await store.setting(StoreKey.monitorOnly) == Self.flag(true)
        blockedTodayStart = try await store.setting(StoreKey.blockedTodayStart).flatMap(Int.init)
        if let saved = try await stored(FilterPause.self, StoreKey.pause) {
            if saved.isCurrent(at: clock(), boot: systemBoot()) {
                pause = saved
                schedulePauseExpiry()
            } else {
                persist(.setting(StoreKey.pause, ""))
            }
        }
        lockdown = try await store.setting(StoreKey.lockdown) == Self.flag(true)
        restoreRevertWindow(from: try await store.setting(StoreKey.revertWindow))
    }

    private func restoreKeptState() async throws {
        if let keys = try await stored([String].self, StoreKey.aiSeenContacts) { aiSeenContacts = Set(keys) }
        if let handled = try await stored([String: Date].self, StoreKey.handledCriticalAlerts) { handledCriticals = handled }
        if let gaps = try await stored([String: EvidenceGapRecord].self, StoreKey.evidenceGaps) { evidenceGaps = gaps }
        if let state = try await stored(VolumeBaselineState.self, StoreKey.volumeBaselines) {
            volumeBaselines = state.baselines
            baselineLastBucket = state.lastBucket
        }
        if let feedback = try await stored(AlertFeedbackLedger.self, StoreKey.alertFeedback) { alertFeedback = feedback }
        if let reviews = try await stored(FindingReviewLedger.self, StoreKey.findingReviews) { findingReviews = reviews }
        if let policies = try await stored([String: DetectionPolicy].self, StoreKey.detectionPolicies) { detectionPolicies = policies }
        if let known = try await stored([String: MCPFingerprint].self, StoreKey.mcpFingerprints) { mcpFingerprints = known }
        if let handled = try await stored([String: Date].self, StoreKey.handledReactions) { handledReactions = handled }
        if let offenses = try await stored(OffenseLedger.self, StoreKey.offenseLedger) { offenseLedger = offenses }
        if let separators = try await stored([RuleSeparator].self, StoreKey.ruleSeparators) { ruleSeparators = separators }
        if let found = try await stored([HostGroup].self, StoreKey.hostGroups) { hostGroups = found }
        if let found = try await stored([HostsProfile].self, StoreKey.hostsProfiles) { hostsProfiles = found }
        hostsOriginal = try await store.setting(StoreKey.hostsOriginal)
        if let found = try await stored([Schedule].self, StoreKey.schedules) { schedules = found }
        if let found = try await stored([PortGroup].self, StoreKey.portGroups) { portGroups = found }
        if let places = try await stored([UUID: UUID].self, StoreKey.separatorPlaces) { separatorPlaces = places }
        if let order = try await stored([UUID].self, StoreKey.savedEvaluationOrder) { savedOrder = order }
        restoreCallState(try await store.setting(Self.callStateKey))
        if let raw = try await store.setting(StoreKey.profileNetworks) {
            if let bound = NetworkSignatures.decodeBindings(raw) {
                profileNetworks = bound.filter { id, _ in profiles.contains { $0.id == id } }
            } else {
                log.error("The networks profiles are bound to could not be read; they are ignored")
            }
        }
        if let stones = try await stored([RulesArchive.Tombstone].self, StoreKey.syncTombstones) { syncTombstones = stones }
        if let seen = try await stored([String: String].self, StoreKey.syncDismissed) { syncDismissed = seen }
        if let seen = try await stored([String: Date].self, StoreKey.syncSealedSeen) { syncSealedSeen = seen }
        if let order = try await stored([UUID].self, StoreKey.evaluationOrder) {
            evaluationOrder = order
            if rowsSkippedAtLoad { heldOrderIDs = Set(order).subtracting(rules.map(\.id)).subtracting(blocklists.map(\.id)) }
        }
        if let raw = try await store.setting(StoreKey.customAlertRules) {
            customRules = CustomAlertRuleSet(CustomAlertRuleJSON.importRules(raw).0)
        }
        restoreDoHList(try await store.setting(StoreKey.dohList))
        if let baseline = try await stored(LanBaselineStore.self, StoreKey.lanBaseline) { lanBaseline = baseline }
        if let raw = try await store.setting(StoreKey.tripwireCanaries), !raw.isEmpty {
            canaryMonitor = TripwireMonitor.decodeFromJSON(Data(raw.utf8))
        }
    }

    private func restoreOffers(freshInstall: Bool) async throws {
        if !freshInstall, !hasAppleServices, try await store.setting(StoreKey.appleServicesOffered) == nil {
            appleServicesOfferPending = true
        }
        if !hasTrackerList, !trackerCatalog.isEmpty, try await store.setting(StoreKey.trackerListOffered) == nil {
            trackerListOfferPending = true
        }
    }

    func bootstrapDefaults(freshInstall: Bool = false) {
        let saves = !rowsSkippedAtLoad
        if groups.isEmpty {
            let first = RuleGroup(name: "My Rules", color: .blue, sortOrder: 0)
            groups = [first]
            if saves { persist(.groups([first])) }
        }
        if freshInstall {
            if !hasAppleServices { insertAppleServices() }
            insertLocalDiscovery()
        }
        if profiles.isEmpty {
            let standard = Profile(name: "Default", symbolName: "person.crop.circle", mode: .alert, isFallback: true,
                                   enabledGroupIDs: Set(groups.map(\.id)), enabledBlocklistIDs: Set(blocklists.map(\.id)), sortOrder: 0)
            profiles = [standard]
            if saves { persist(.profiles([standard])) }
        }
        enforceSingleFallback()
        guard activeProfile == nil else { return }
        activeProfileID = (profiles.first { isHere($0.machineID) } ?? profiles.first)?.id
        if saves, let id = activeProfileID { persist(.setting(StoreKey.activeProfileID, id.uuidString)) }
    }
}

private extension Connection {
    var endedAtQuit: Connection {
        var ended = self
        ended.isLive = false
        if ended.state == .established || ended.state == .datagram { ended.state = .closed }
        return ended
    }
}
