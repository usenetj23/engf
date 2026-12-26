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
        newServerWatches = await currentServerWatches() ?? []
        isLoaded = true
        refreshFlawListsIfDue()
        observeRuleChange()
        reconcileOrder()
        auditRules()
        syncControlServer()
        watchScreenLock()
        watchManagedSettings()
        syncSyslog()
        restoreTamperSigns()
        loadConfigurationVersions()
        if !storeUnreadable { checkChangesWhileClosed(foundAtLaunch) }
    }

    private func restoreFromStore() async throws {
        unreadableSettingKeys = []
        restoredSettingKeys = []
        heldSettingKeys = []
        let read = try await store.readAppSettings()
        settings = read.settings
        if read.unreadable { noteUnreadableSetting(StoreKey.appSettings) }
        if read.restored { restoredSettingKeys.append(StoreKey.appSettings) }
        hasReadSettings = true
        ensureInstallationID()
        restoreSecrets()
        refreshHomeLocation()
        let historyDays = Double(max(1, settings.historyRetentionDays))
        let snapshot = try await store.loadSnapshot(connectionsSince: Date().addingTimeInterval(-historyDays * 86_400))
        let freshInstall = snapshot.groups.isEmpty && snapshot.rules.isEmpty && snapshot.profiles.isEmpty && snapshot.skippedRows == 0
        rowsSkippedAtLoad = snapshot.skippedRows > 0
        if rowsSkippedAtLoad {
            reportUnreadable("\(snapshot.skippedRows) saved rules, groups or profiles could not be read and are left out. They stay in the database unchanged.")
        }
        if snapshot.skippedConnections > 0 {
            reportUnreadable("\(snapshot.skippedConnections) entries of the connection history could not be read and are left out. They stay in the database unchanged.")
        }
        isFreshInstall = freshInstall
        restoreConfiguration(snapshot)
        try await restoreHistory(snapshot)
        try await restoreSwitches()
        try await restoreKeptState()
        bootstrapDefaults(freshInstall: freshInstall)
        replaceLegacyAppleServices()
        if let cache = try await stored(ThreatIntelCache.self, StoreKey.threatIntelCache, cache: true) {
            threatIntelCache = cache
            threatVerdicts = cache.verdicts
        }
        try await restoreOffers(freshInstall: freshInstall)
        refreshTrackerList()
        resetDailyCounters(now: clock())
        refreshConnections()
        if let ended = try? await stored([Rule].self, StoreKey.endedRules) { endedRules = ended }
        reconcileNewAppRules()
        if !unreadableSettingKeys.isEmpty {
            reportUnreadable("\(unreadableSettingKeys.count) saved settings could not be read. eNGF uses defaults for them, and a copy of what was saved stays in the database.")
        }
        if !restoredSettingKeys.isEmpty, lastError == nil {
            lastError = ModelError(title: "Saved settings restored",
                                   message: "\(restoredSettingKeys.count) saved settings that an older version of eNGF could not read are restored.")
        }
        await purgeSessionRules()
        await pinTeamlessAppRefs()
        refreshDNSResolver()
        refreshRouting()
        syncCaptureAccess()
    }

    private func stored<Value: Decodable>(_ type: Value.Type, _ key: String, cache: Bool = false) async throws -> Value? {
        try await read(key, cache: cache) { try JSONDecoder().decode(Value.self, from: Data($0.utf8)) }
    }

    private func read<Value>(_ key: String, cache: Bool = false, parse: (String) throws -> Value) async throws -> Value? {
        let saved = try await store.setting(key)
        if !cache, let copy = try await store.setting(Store.unreadableKey(key)) {
            if Self.latestWins.contains(key), let saved, saved != copy || copy.isEmpty {
                try await store.dropSetAside(key)
            } else if let value = try? parse(copy) {
                try await store.restoreSetAside(key)
                restoredSettingKeys.append(key)
                return value
            }
        }
        guard let saved, !(saved.isEmpty && Self.clearedAsEmpty.contains(key)) else { return nil }
        do {
            return try parse(saved)
        } catch {
            guard !cache else { return nil }
            log.error("saved setting \(key, privacy: .public) could not be read: \(String(describing: error), privacy: .public)")
            try await store.setAside(key)
            noteUnreadableSetting(key)
            return nil
        }
    }

    private struct UnknownValue: Error {}

    private func storedFlag(_ key: String) async throws -> Bool? {
        try await read(key) { text in
            guard text == Self.flag(true) || text == Self.flag(false) else { throw UnknownValue() }
            return text == Self.flag(true)
        }
    }

    private static let clearedAsEmpty = Set(ConfigurationFingerprint.protectionKeys + [StoreKey.pause, StoreKey.evaluationOrder, StoreKey.savedEvaluationOrder])
    private static let latestWins = clearedAsEmpty.union([StoreKey.profileNetworks])

    private func noteUnreadableSetting(_ key: String) {
        if !unreadableSettingKeys.contains(key) { unreadableSettingKeys.append(key) }
        heldSettingKeys.insert(key)
    }

    private func reportUnreadable(_ line: String) {
        let title = "Some saved items could not be read"
        if let shown = lastError, shown.title == title {
            lastError = ModelError(title: title, message: shown.message + "\n" + line)
        } else {
            lastError = ModelError(title: title, message: line)
        }
    }

    private func restoreConfiguration(_ snapshot: StoreSnapshot) {
        groups = snapshot.groups
        rules = snapshot.rules
        appGroups = snapshot.appGroups
        profiles = snapshot.profiles
        blocklists = snapshot.blocklists.map(Self.withCurrentSummary)
        restoreFeedCredentials()
    }

    private func restoreHistory(_ snapshot: StoreSnapshot) async throws {
        flows.removeAll()
        for saved in snapshot.connections where flows[saved.id] == nil {
            flows[saved.id] = saved.endedAtQuit
        }
        uploads.begin(with: snapshot.connections, now: clock())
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
        for connection in snapshot.connections where ledger.apps[connection.app.id] == nil { ledger.registerApp(connection.app) }
    }

    private func savedDate(_ key: String) async throws -> Date? {
        try await store.setting(key).flatMap(Double.init).map(Date.init(timeIntervalSince1970:))
    }

    private func restoreSwitches() async throws {
        let savedMode = try await read(StoreKey.mode) { text in
            guard let known = OperatingMode(rawValue: text) else { throw UnknownValue() }
            return known
        }
        if let savedMode { mode = savedMode }
        if let id = try await store.setting(StoreKey.activeProfileID).flatMap(UUID.init(uuidString:)),
           profiles.contains(where: { $0.id == id }) { activeProfileID = id }
        filterEnabled = try await storedFlag(StoreKey.filterEnabled) ?? true
        monitorOnly = try await storedFlag(StoreKey.monitorOnly) ?? false
        blockedTodayStart = try await store.setting(StoreKey.blockedTodayStart).flatMap(Int.init)
        if let saved = try await stored(FilterPause.self, StoreKey.pause) {
            if saved.isCurrent(at: clock(), boot: systemBoot()) {
                pause = saved
                schedulePauseExpiry()
            } else {
                persist(.setting(StoreKey.pause, ""))
            }
        }
        lockdown = try await storedFlag(StoreKey.lockdown) ?? false
        if !restoreRevertWindow(from: try await store.setting(StoreKey.revertWindow)) {
            reportUnreadable("A change may have been waiting to be put back, but what was saved about it could not be read. Check the rules and switches you changed last.")
        }
    }

    private func restoreKeptState() async throws {
        if let keys = try await stored([String].self, StoreKey.aiSeenContacts) { aiSeenContacts = Set(keys) }
        if let known = try await stored(CountryWatch.self, StoreKey.programCountries) { countryWatch = known }
        if let known = try await stored(NewAppLedger.self, StoreKey.newApps) {
            newApps = known
        } else if ledger.apps.isEmpty {
            newApps.historyBegins(at: clock())
            persistNewApps()
        }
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
        if let known = try await stored(LaunchItemLedger.self, StoreKey.launchItems) { launchItems = known }
        if let handled = try await stored([String: Date].self, StoreKey.handledReactions) { handledReactions = handled }
        if let recorded = try await stored([String: Date].self, StoreKey.recordedFindings) { recordedFindings = recorded }
        if let unsent = try await stored(Set<String>.self, StoreKey.unsentFindings) { unsentFindings = unsent; findingsToResend = unsent }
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
        let bindings = try await read(StoreKey.profileNetworks) { text in
            guard let bound = NetworkSignatures.decodeBindings(text) else { throw UnknownValue() }
            return bound
        }
        if let bindings { profileNetworks = bindings.filter { id, _ in profiles.contains { $0.id == id } } }
        if let stones = try await stored([RulesArchive.Tombstone].self, StoreKey.syncTombstones) { syncTombstones = stones }
        if let merged = try await stored([RulesArchive.Tombstone].self, StoreKey.syncMergedRules) { syncTombstones += merged }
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
        if let kept = try await stored(FlawLists.self, StoreKey.flawLists, cache: true) { flawLists = kept }
        if let kept = try await stored(NVDRecord.self, StoreKey.nvd, cache: true) { (nvd, nvdRevision) = (kept, nvdRevision + 1) }
        if let saved = try await stored([RuleGroupSubscription].self, StoreKey.ruleSubscriptions) {
            restoreRuleSubscriptions(saved, checks: try await stored([UUID: RuleGroupCheck].self, StoreKey.ruleSubscriptionChecks, cache: true) ?? [:])
        }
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
