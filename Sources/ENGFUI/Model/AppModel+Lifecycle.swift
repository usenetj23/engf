import AppKit
import ENGFCore

extension AppModel {
    public func start() async {
        guard !started else { return }
        started = true
        if !isLoaded { await load() }
        evidenceFindingIDs = (try? await store.evidenceFindingIDs()) ?? []
        tlsPosture.load(rows: (try? await store.tlsPostureRows(now: Date())) ?? [])
        tlsPostureRevision &+= 1
        syncLoginItem()
        SystemNotifier.requestAuthorizationIfNeeded()
        SystemNotifier.actionHandler = { [weak self] category, actionID in
            guard let self else { return }
            self.windowOpener?()
            if category == "learning" { self.isLearningReviewShown = true }
            switch actionID {
            case "manageRules": self.navigate(to: .rules)
            case "reviewDevices": self.navigate(to: .traffic)
            default: break
            }
        }
        scheduleVerdictReevaluation()
        tasks.append(Task { [weak self] in await self?.runSelfIntegrityCheck() })
        refreshHostsAccess()
        startHostsGuard()
        if watchesNetwork {
            networkWatcher = NetworkWatcher(onChange: { [weak self] in self?.watcherReported($0) },
                                            onAccess: { [weak self] in self?.wifiNameAccess = $0 })
        }
        syncHomeLocator()
        onSettingsChanged?(settings)
        exitWatcher = ProcessExitWatcher { [weak self] appID in
            Task { @MainActor in self?.appDidQuit(appID: appID) }
        }
        watchUntilQuitApps()
        lanBonjour.start()
        lanBonjourTask = Task { [weak self] in
            guard let watcher = self?.lanBonjour else { return }
            for await observation in watcher.results() {
                await MainActor.run { [weak self] in
                    guard let self else { return }
                    var device = observation.device
                    guard self.isNeighbourAddress(device.ip) else { return }
                    if device.hostname == nil { device.hostname = observation.kind.kindHint }
                    self.lanDevices = LanDevices.merge(self.lanDevices, [self.applyBaselineTrust(device)], at: Date())
                }
            }
        }
        applyTripwireSettings()
        refreshLocations()
        checkCityDatabaseUpdate()
        checkCountryDatabaseUpdate()
        loadStagedUpdates()
        refreshDueBlocklists()
        tasks.append(Task { [weak self] in await self?.reloadChangedImportedBlocklists() })
        if settings.learningReviewSince != nil { isLearningReviewShown = true }
        endLearningIfDue(now: clock())
        tasks.append(Task { [weak self] in
            var tick = 0
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                tick += 1
                self?.secondTick(tick)
            }
        })
        tasks.append(Task { [weak self] in
            try? await Task.sleep(for: .seconds(20))
            while !Task.isCancelled {
                await self?.checkSyncOffers()
                try? await Task.sleep(for: Self.syncCheckInterval)
            }
        })
        guard let backend else { status = .unavailable(reason: "Filter extension not installed"); return }
        tasks.append(Task { [weak self] in for await s in backend.statusStream { self?.status = s } })
        tasks.append(Task { [weak self] in for await e in backend.connectionEvents { self?.handle(e) } })
        tasks.append(Task { [weak self] in for await t in backend.trafficSamples { self?.handle(t) } })
        tasks.append(Task { [weak self] in for await a in backend.pendingAlerts { self?.enqueueAlert(a) } })
        await backend.start()
        syncLinkWatches()
        guard !storeUnreadable else { return }
        await backend.setEnabled(filterEnabled)
        await backend.apply(configuration: guardedConfiguration(engineConfiguration))
    }

    public func sessionWillEnd() async {
        let ids = Set(rules.filter { $0.lifetime == .untilLogout }.map(\.id))
        guard !ids.isEmpty, !storeUnreadable else { return }
        rules.removeAll { ids.contains($0.id) }
        persist(.deleteRules(Array(ids)))
        await backend?.apply(configuration: engineConfiguration)
    }

    public func stop() async {
        captures.stop()
        tasks.forEach { $0.cancel() }
        tasks.removeAll()
        networkWatcher = nil
        signatureRetry?.cancel()
        homeLocator = nil
        exitWatcher?.stopAll()
        exitWatcher = nil
        pauseExpiry?.cancel()
        lanBonjourTask?.cancel()
        lanBonjourTask = nil
        lanBonjour.stop()
        stopTripwires()
        if networkDNSUntil != nil {
            encryptAgain()
            try? await Task.sleep(for: .milliseconds(500))
        }
        dnsResolver?.stop()
        dnsResolver = nil
        dnsResolverRunning = false
        await backend?.stop()
        await flushPersistence()
        await sealConfiguration(source: .quit)
        started = false
    }

    func load() async {
        let foundAtLaunch = await readSetupAtLaunch()
        do {
            settings = try await store.loadAppSettings()
            hasReadSettings = true
            ensureInstallationID()
            restoreSecrets()
            refreshHomeLocation()
            let retention = Date().addingTimeInterval(-Double(max(1, settings.historyRetentionDays)) * 86_400)
            let snapshot = try await store.loadSnapshot(connectionsSince: retention)
            let freshInstall = snapshot.groups.isEmpty && snapshot.rules.isEmpty && snapshot.profiles.isEmpty && snapshot.skippedRows == 0
            rowsSkippedAtLoad = snapshot.skippedRows > 0
            if snapshot.skippedRows > 0 {
                lastError = ModelError(title: "Some saved items could not be read",
                                       message: "\(snapshot.skippedRows) saved rules, groups or profiles could not be read and are left out. They stay in the database unchanged.")
            }
            isFreshInstall = freshInstall
            rules = snapshot.rules; groups = snapshot.groups; appGroups = snapshot.appGroups
            profiles = snapshot.profiles; blocklists = snapshot.blocklists
            restoreFeedCredentials()
            flows = Dictionary(snapshot.connections.map { c in
                var c = c
                c.isLive = false
                if c.state == .established || c.state == .datagram { c.state = .closed }
                return (c.id, c)
            }, uniquingKeysWith: { first, _ in first })
            ledger = TrafficLedger()
            ledger.load(rows: snapshot.trafficRows)
            for app in try await store.loadApps() { ledger.registerApp(app) }
            for c in snapshot.connections { ledger.registerApp(c.app) }
            if let raw = try await store.setting(StoreKey.mode), let m = OperatingMode(rawValue: raw) { mode = m }
            if let raw = try await store.setting(StoreKey.activeProfileID), let id = UUID(uuidString: raw), profiles.contains(where: { $0.id == id }) { activeProfileID = id }
            filterEnabled = try await store.setting(StoreKey.filterEnabled) != "0"
            monitorOnly = try await store.setting(StoreKey.monitorOnly) == "1"
            blockedTodayStart = try await store.setting(StoreKey.blockedTodayStart).flatMap(Int.init)
            if let raw = try await store.setting(StoreKey.pause), let saved = try? JSONDecoder().decode(FilterPause.self, from: Data(raw.utf8)) {
                if saved.isCurrent(at: clock(), boot: systemBoot()) { pause = saved; schedulePauseExpiry() } else { persist(.setting(StoreKey.pause, "")) }
            }
            lockdown = try await store.setting(StoreKey.lockdown) == "1"
            restoreRevertWindow(from: try await store.setting(StoreKey.revertWindow))
            if let raw = try await store.setting(StoreKey.aiSeenContacts),
               let keys = try? JSONDecoder().decode([String].self, from: Data(raw.utf8)) { aiSeenContacts = Set(keys) }
            if let raw = try await store.setting(StoreKey.handledCriticalAlerts),
               let handled = try? JSONDecoder().decode([String: Date].self, from: Data(raw.utf8)) { handledCriticals = handled }
            if let raw = try await store.setting(StoreKey.evidenceGaps),
               let gaps = try? JSONDecoder().decode([String: EvidenceGapRecord].self, from: Data(raw.utf8)) { evidenceGaps = gaps }
            if let raw = try await store.setting(StoreKey.volumeBaselines),
               let state = try? JSONDecoder().decode(VolumeBaselineState.self, from: Data(raw.utf8)) {
                volumeBaselines = state.baselines
                baselineLastBucket = state.lastBucket
            }
            if let raw = try await store.setting(StoreKey.alertFeedback),
               let ledger = try? JSONDecoder().decode(AlertFeedbackLedger.self, from: Data(raw.utf8)) {
                alertFeedback = ledger
            }
            if let raw = try await store.setting(StoreKey.findingReviews),
               let ledger = try? JSONDecoder().decode(FindingReviewLedger.self, from: Data(raw.utf8)) {
                findingReviews = ledger
            }
            if let raw = try await store.setting(StoreKey.detectionPolicies),
               let policies = try? JSONDecoder().decode([String: DetectionPolicy].self, from: Data(raw.utf8)) {
                detectionPolicies = policies
            }
            if let raw = try await store.setting(StoreKey.mcpFingerprints),
               let known = try? JSONDecoder().decode([String: MCPFingerprint].self, from: Data(raw.utf8)) { mcpFingerprints = known }
            if let raw = try await store.setting(StoreKey.handledReactions),
               let handled = try? JSONDecoder().decode([String: Date].self, from: Data(raw.utf8)) { handledReactions = handled }
            if let raw = try await store.setting(StoreKey.offenseLedger),
               let ledger = try? JSONDecoder().decode(OffenseLedger.self, from: Data(raw.utf8)) {
                offenseLedger = ledger
            }
            if let raw = try await store.setting(StoreKey.ruleSeparators),
               let separators = try? JSONDecoder().decode([RuleSeparator].self, from: Data(raw.utf8)) { ruleSeparators = separators }
            if let raw = try await store.setting(StoreKey.hostGroups),
               let groups = try? JSONDecoder().decode([HostGroup].self, from: Data(raw.utf8)) { hostGroups = groups }
            if let raw = try await store.setting(StoreKey.hostsProfiles),
               let found = try? JSONDecoder().decode([HostsProfile].self, from: Data(raw.utf8)) { hostsProfiles = found }
            hostsOriginal = try await store.setting(StoreKey.hostsOriginal)
            if let raw = try await store.setting(StoreKey.schedules),
               let found = try? JSONDecoder().decode([Schedule].self, from: Data(raw.utf8)) { schedules = found }
            if let raw = try await store.setting(StoreKey.portGroups),
               let groups = try? JSONDecoder().decode([PortGroup].self, from: Data(raw.utf8)) { portGroups = groups }
            if let raw = try await store.setting(StoreKey.separatorPlaces),
               let places = try? JSONDecoder().decode([UUID: UUID].self, from: Data(raw.utf8)) { separatorPlaces = places }
            if let raw = try await store.setting(StoreKey.savedEvaluationOrder),
               let order = try? JSONDecoder().decode([UUID].self, from: Data(raw.utf8)) { savedOrder = order }
            restoreCallState(try await store.setting(Self.callStateKey))
            if let raw = try await store.setting(StoreKey.profileNetworks) {
                if let bound = NetworkSignatures.decodeBindings(raw) {
                    profileNetworks = bound.filter { id, _ in profiles.contains { $0.id == id } }
                } else {
                    log.error("The networks profiles are bound to could not be read; they are ignored")
                }
            }
            if let raw = try await store.setting(StoreKey.syncTombstones),
               let stones = try? JSONDecoder().decode([RulesArchive.Tombstone].self, from: Data(raw.utf8)) { syncTombstones = stones }
            if let raw = try await store.setting(StoreKey.syncDismissed),
               let seen = try? JSONDecoder().decode([String: String].self, from: Data(raw.utf8)) { syncDismissed = seen }
            if let raw = try await store.setting(StoreKey.syncSealedSeen),
               let seen = try? JSONDecoder().decode([String: Date].self, from: Data(raw.utf8)) { syncSealedSeen = seen }
            if let raw = try await store.setting(StoreKey.evaluationOrder),
               let order = try? JSONDecoder().decode([UUID].self, from: Data(raw.utf8)) {
                evaluationOrder = order
                if rowsSkippedAtLoad { heldOrderIDs = Set(order).subtracting(rules.map(\.id)).subtracting(blocklists.map(\.id)) }
            }
            if let raw = try await store.setting(StoreKey.customAlertRules) {
                let (rules, _) = CustomAlertRuleJSON.importRules(raw)
                customRules = CustomAlertRuleSet(rules)
            }
            restoreDoHList(try await store.setting(StoreKey.dohList))
            if let raw = try await store.setting(StoreKey.lanBaseline),
               let baseline = try? JSONDecoder().decode(LanBaselineStore.self, from: Data(raw.utf8)) {
                lanBaseline = baseline
            }
            if let raw = try await store.setting(StoreKey.tripwireCanaries), !raw.isEmpty {
                canaryMonitor = TripwireMonitor.decodeFromJSON(Data(raw.utf8))
            }
            bootstrapDefaults(freshInstall: freshInstall)
            replaceLegacyAppleServices()
            if let raw = try await store.setting(StoreKey.threatIntelCache),
               let cache = try? JSONDecoder().decode(ThreatIntelCache.self, from: Data(raw.utf8)) {
                threatIntelCache = cache
                threatVerdicts = cache.verdicts
            }
            if !freshInstall, !hasAppleServices, try await store.setting(StoreKey.appleServicesOffered) == nil { appleServicesOfferPending = true }
            if !hasTrackerList, !trackerCatalog.isEmpty,
               try await store.setting(StoreKey.trackerListOffered) == nil { trackerListOfferPending = true }
            refreshTrackerList()
            resetDailyCounters(now: clock())
            refreshConnections()
            if let raw = try? await store.setting(StoreKey.endedRules),
               let ended = try? JSONDecoder().decode([Rule].self, from: Data(raw.utf8)) { endedRules = ended }
            await purgeSessionRules()
            await pinTeamlessAppRefs()
            refreshDNSResolver()
            refreshRouting()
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

    func bootstrapDefaults(freshInstall: Bool = false) {
        let saves = !rowsSkippedAtLoad
        if groups.isEmpty {
            let g = RuleGroup(name: "My Rules", color: .blue, sortOrder: 0)
            groups = [g]
            if saves { persist(.groups([g])) }
        }
        if freshInstall && !hasAppleServices { insertAppleServices() }
        if freshInstall { insertLocalDiscovery() }
        if profiles.isEmpty {
            let p = Profile(name: "Default", symbolName: "person.crop.circle", mode: .alert, isFallback: true,
                            enabledGroupIDs: Set(groups.map(\.id)), enabledBlocklistIDs: Set(blocklists.map(\.id)), sortOrder: 0)
            profiles = [p]
            if saves { persist(.profiles([p])) }
        }
        enforceSingleFallback()
        if activeProfileID == nil || !profiles.contains(where: { $0.id == activeProfileID }) {
            activeProfileID = (profiles.first { isHere($0.machineID) } ?? profiles.first)?.id
            if saves, let id = activeProfileID { persist(.setting(StoreKey.activeProfileID, id.uuidString)) }
        }
    }

    func enforceSingleFallback() {
        guard !profiles.isEmpty, profiles.filter(\.isFallback).count != 1 else { return }
        let keep = (profiles.filter(\.isFallback).isEmpty ? profiles : profiles.filter(\.isFallback))
            .min { $0.sortOrder != $1.sortOrder ? $0.sortOrder < $1.sortOrder : $0.name < $1.name }?.id
        for i in profiles.indices where profiles[i].isFallback != (profiles[i].id == keep) {
            profiles[i].isFallback = profiles[i].id == keep
            if !rowsSkippedAtLoad { persist(.profiles([profiles[i]])) }
        }
    }

    func resetDailyCounters(now: Date) {
        let start = Int(Calendar.current.startOfDay(for: now).timeIntervalSince1970)
        guard blockedTodayStart != start else { return }
        blockedTodayStart = start
        for i in blocklists.indices where blocklists[i].blockedToday != 0 {
            blocklists[i].blockedToday = 0
            dirtyBlocklistIDs.insert(blocklists[i].id)
        }
        persist(.setting(StoreKey.blockedTodayStart, String(start)))
    }

    func enqueueAlert(_ alert: PendingAlert) {
        guard let queue = alertQueue else { return }
        guard settings.showAlerts else { releaseUnasked([alert]); return }
        if hasReadSettings, !settings.hasCompletedOnboarding, isOnboardingShown { releaseUnasked([alert], origin: .firstStart); return }
        var alert = alert
        if alert.endpoint.geo == nil { alert.endpoint.geo = geoIP?.lookup(ip: alert.endpoint.ip) }
        let before = queue.alerts.count
        queue.enqueue(alert)
        if queue.alerts.count > before {
            overflowNoticed = false
            notifyPrompt(alert)
            let now = Date()
            if settings.playAlertSound, now.timeIntervalSince(lastAlertSoundAt) >= Self.alertSoundInterval {
                lastAlertSoundAt = now
                alertSound()
            }
        }
    }

    public func alertQueueOverflowed(_ alert: PendingAlert) {
        if !overflowNoticed {
            overflowNoticed = true
            let waiting = pendingAlerts.count
            lastError = ModelError(title: "Too many alerts are waiting",
                                   message: "\(waiting) connections are waiting for an answer, so eNGF is denying new ones without asking, starting with one from \(alert.app.name). Answer the waiting alerts, or switch to Silent Allow or Silent Deny.")
        }
        guard let backend else { return }
        Task { await backend.resolve(alert: alert, decision: AlertDecision(action: .deny, remember: .once, origin: .queueFull)) }
    }

    func releaseUnasked(_ alerts: [PendingAlert], origin: AlertDecision.Origin = .alertsOff) {
        let alerts = held(alerts)
        guard let backend, !alerts.isEmpty else { return }
        let decision = AlertDecision(action: .allow, remember: .once, origin: origin)
        Task { for a in alerts { await backend.resolve(alert: a, decision: decision) } }
    }

    func pinTeamlessAppRefs() async {
        let teamless: (AppRef) -> Bool = { $0.identifyBy == .signature && $0.teamID == nil && $0.bundleID != nil }
        var refs: [AppRef] = rules.compactMap { if case .app(let r) = $0.condition.app, teamless(r) { r } else { nil } }
        refs += appGroups.flatMap(\.members).filter(teamless)
        guard !refs.isEmpty else { return }
        let lookups = Dictionary(refs.map { ($0.bundleID!, $0.path) }, uniquingKeysWith: { first, _ in first })
        let teams: [String: String] = await Task.detached(priority: .utility) {
            let resolver = AppIdentityResolver()
            var found: [String: String] = [:]
            for (bundleID, path) in lookups {
                let installed = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID).flatMap { Bundle(url: $0)?.executableURL?.path }
                for candidate in [path, installed].compactMap({ $0 }) {
                    let app = resolver.identity(executablePath: candidate)
                    guard app.bundleID == bundleID || app.helperBundleID == bundleID,
                          app.signing.kind == .developerID, let team = app.signing.teamID else { continue }
                    found[bundleID] = team
                    break
                }
            }
            return found
        }.value
        guard !teams.isEmpty else { return }
        let pinned: (AppRef) -> AppRef = { ref in
            guard teamless(ref), let team = teams[ref.bundleID!] else { return ref }
            var r = ref; r.teamID = team; return r
        }
        var changedRules: [Rule] = []
        for i in rules.indices {
            guard case .app(let ref) = rules[i].condition.app, pinned(ref) != ref else { continue }
            rules[i].condition.app = .app(pinned(ref))
            changedRules.append(rules[i])
        }
        if !changedRules.isEmpty { persist(.rules(changedRules)) }
        for i in appGroups.indices {
            let members = appGroups[i].members.map(pinned)
            guard members != appGroups[i].members else { continue }
            appGroups[i].members = members
            persist(.appGroups([appGroups[i]]))
        }
    }

    func purgeSessionRules() async {
        let now = clock()
        let boot = Int(systemBoot().timeIntervalSince1970)
        let previousBoot = (try? await store.setting(StoreKey.bootTime)).flatMap { $0 }.flatMap(Int.init)
        let rebooted = previousBoot.map { $0 < boot - 120 } ?? false
        persist(.setting(StoreKey.bootTime, String(boot)))
        let session = loginSession()
        let previousSession = (try? await store.setting(StoreKey.loginSession)).flatMap { $0 }.flatMap(Int.init)
        let loggedOut = rebooted || (session != nil && previousSession != nil && session != previousSession)
        if let session { persist(.setting(StoreKey.loginSession, String(session))) }
        let doomed = rules.filter { r in
            switch r.lifetime {
            case .forever: false
            case .untilQuit: true
            case .untilRestart: rebooted
            case .untilLogout: loggedOut
            case .until(let d): d <= now
            }
        }
        guard !doomed.isEmpty else { return }
        let ids = Set(doomed.map(\.id))
        keepEnded(doomed)
        rules.removeAll { ids.contains($0.id) }
        persist(.deleteRules(Array(ids)))
    }


    static let maxHiddenFlows = FilterLimits.hiddenFlows

    func handle(_ event: ConnectionEvent) {
        switch event {
        case .opened(var c):
            let hidden = isHidden(c.app)
            let kept = hidden ? hiding(c) : c
            let seenBefore = hiddenFlowIDs[c.id] != nil
            if hidden {
                if hiddenFlowIDs.count >= Self.maxHiddenFlows { hiddenFlowIDs.removeAll() }
                hiddenFlowIDs[c.id] = kept.id
            }
            let listed = flows[kept.id]?.lastSeen
            let isNew = flows[kept.id] == nil
            if var existing = flows[kept.id] {
                existing.connectionCount += kept.connectionCount
                existing.state = kept.state; existing.verdict = kept.verdict; existing.isLive = kept.isLive
                existing.app.signing = kept.app.signing
                existing.lastSeen = kept.lastSeen; existing.establishedAt = kept.establishedAt ?? existing.establishedAt; existing.pid = hidden ? nil : kept.pid ?? existing.pid
                flows[kept.id] = existing
            } else {
                var added = kept
                if !hidden, added.endpoint.geo == nil { added.endpoint.geo = geoIP?.lookup(ip: added.endpoint.ip) }
                flows[kept.id] = added
                if !hidden { c = added }
            }
            checkProgramChange(c.app)
            if !hidden {
                if c.isDenied, isChangedProgram(c.app) {
                    c.verdict.reason += " (\(Self.changedProgramReason))"
                    flows[kept.id]?.verdict = c.verdict
                }
            }
            ledger.record(app: c.app, at: c.lastSeen, connections: c.connectionCount, denied: c.isDenied ? c.connectionCount : 0)
            if c.isDenied { blockedSinceTick = true }
            noteMatch(c.verdict, count: c.connectionCount, at: c.lastSeen)
            if let pid = c.pid, hasUntilQuitRule(for: c.app) { watchProcess(pid, of: c.app) }
            flowChanged(kept.id, listedAt: listed)
            if c.app.startedByPath == nil, let pid = c.pid { c.app.startedByPath = ResponsibleProcess.executable(for: pid) }
            if !hidden { pendingLog.append(LogEntry(c)) }
            if !hidden { suggestRule(for: c) }
            if hidden ? !seenBefore : isNew { runExtras(for: c); noticeDecision(c) }
        case .traffic(let original, let sent, let recv, let at):
            let id = storedID(original)
            guard var c = flows[id] else { return }
            let listed = c.lastSeen
            c.bytesSent &+= sent; c.bytesReceived &+= recv; c.lastSeen = at; c.isLive = true
            flows[id] = c
            let moved = accumulatedByFlow[id]
            accumulatedByFlow[id] = RuleRate(up: (moved?.up ?? 0) + Double(sent), down: (moved?.down ?? 0) + Double(recv))
            if let ruleID = c.verdict.matchedRuleID {
                accumulatedRuleOut[ruleID, default: 0] += Double(sent)
                accumulatedRuleIn[ruleID, default: 0] += Double(recv)
            }
            flowChanged(id, listedAt: listed)
        case .closed(let original, let at):
            let id = storedID(original)
            guard var c = flows[id] else { return }
            let listed = c.lastSeen
            let sharedAndBusy = id != original && hiddenRowHasOtherFlows(id, except: original)
            hiddenFlowIDs[original] = nil
            c.isLive = sharedAndBusy; c.lastSeen = at
            if c.state == .established || c.state == .datagram { c.state = .closed }
            flows[id] = c
            flowChanged(id, listedAt: listed)
        case .appTerminated(let appID, _):
            appDidQuit(appID: appID)
        case .alertWithdrawn(let id):
            alertQueue?.withdraw(id: id)
        case .dnsCommand(let found):
            noteDNSCommand(found)
        case .inspected(let report):
            noteInspection(report)
        case .routed(let original, let outcome):
            noteRoute(outcome, forFlow: original)
        case .configurationFault(let fault):
            noteConfigurationFault(fault)
        case .configurationReverted(let notice):
            noteRevert(notice)
        }
    }

    func untilQuitApps() -> [AppRef] {
        rules.compactMap { r in
            guard r.lifetime == .untilQuit, case .app(let ref) = r.condition.app else { return nil }
            return ref
        }
    }

    func hasUntilQuitRule(for app: AppIdentity) -> Bool {
        rules.contains { r in
            guard r.lifetime == .untilQuit, case .app(let ref) = r.condition.app else { return false }
            return ref.matches(app)
        }
    }

    func watchUntilQuitApps() {
        guard exitWatcher != nil else { return }
        let refs = untilQuitApps()
        guard !refs.isEmpty else { return }
        let recent = Date().addingTimeInterval(-600)
        for c in flows.values where c.isLive || c.lastSeen >= recent {
            guard let pid = c.pid, refs.contains(where: { $0.matches(c.app) }) else { continue }
            watchProcess(pid, of: c.app)
        }
    }

    func watchProcess(_ pid: Int32, of app: AppIdentity) {
        guard let exitWatcher, !app.path.isEmpty, AppIdentityResolver.executablePath(pid: pid) == app.path else { return }
        exitWatcher.watch(pid: pid, key: app.id)
    }

    func flowChanged(_ id: String, listedAt previous: Date?) {
        dirtyFlowIDs.insert(id)
        flowChanges.note(id, listedAt: previous)
    }

    func handle(_ t: TrafficSampleEvent) {
        ledger.record(app: t.app, at: t.at, bytesIn: t.bytesIn, bytesOut: t.bytesOut)
        accumulatedIn += Double(t.bytesIn); accumulatedOut += Double(t.bytesOut)
        accumulatedByApp[t.app.id, default: 0] += Double(t.bytesIn + t.bytesOut)
    }

    func countMatch(of ruleID: UUID, at date: Date) {
        let pending = pendingRuleMatches[ruleID]
        pendingRuleMatches[ruleID] = (count: (pending?.count ?? 0) + 1, at: max(pending?.at ?? date, date))
    }

    private func noteMatch(_ verdict: Verdict, count: Int, at date: Date) {
        if let id = verdict.matchedRuleID {
            let pending = pendingRuleMatches[id]
            pendingRuleMatches[id] = (count: (pending?.count ?? 0) + count, at: max(pending?.at ?? date, date))
        } else if let id = verdict.matchedBlocklistID {
            pendingBlocklistMatches[id, default: 0] += count
        }
    }

    func applyMatchCounts() {
        guard !pendingRuleMatches.isEmpty || !pendingBlocklistMatches.isEmpty else { return }
        var counted: [Rule]?
        var countedLists: [Blocklist]?
        if !pendingRuleMatches.isEmpty {
            var updated = rules
            for i in updated.indices {
                guard let match = pendingRuleMatches[updated[i].id] else { continue }
                updated[i].matchCount += match.count
                updated[i].lastMatchedAt = max(updated[i].lastMatchedAt ?? match.at, match.at)
                dirtyRuleIDs.insert(updated[i].id)
            }
            pendingRuleMatches.removeAll(keepingCapacity: true)
            counted = updated
        }
        if !pendingBlocklistMatches.isEmpty {
            var updated = blocklists
            for i in updated.indices {
                guard let count = pendingBlocklistMatches[updated[i].id] else { continue }
                updated[i].blockedToday += count
                dirtyBlocklistIDs.insert(updated[i].id)
            }
            pendingBlocklistMatches.removeAll(keepingCapacity: true)
            countedLists = updated
        }
        recordStatistics(rules: counted, blocklists: countedLists)
    }

    func refreshConnections() {
        let changes = flowChanges
        flowChanges = FlowChanges()
        let changedCount = changes.listed.count + changes.added.count
        guard connections.count + changes.added.count == flows.count, changedCount * 2 <= flows.count else { return rebuildConnections() }
        guard changedCount > 0 else { return }
        guard let head = Self.mergedHead(of: connections, changes: changes, flows: flows) else { return rebuildConnections() }
        connections.replaceSubrange(0..<head.cut, with: head.rows)
        dataVersion &+= 1
    }

    nonisolated static func mergedHead(of list: [Connection], changes: FlowChanges, flows: [String: Connection]) -> (cut: Int, rows: [Connection])? {
        var stale: [Int] = []
        stale.reserveCapacity(changes.listed.count)
        var changed: [Connection] = []
        changed.reserveCapacity(changes.listed.count + changes.added.count)
        for (id, listedAt) in changes.listed {
            let i = listIndex(lastSeen: listedAt, id: id, in: list)
            guard i < list.count, list[i].id == id, let now = flows[id] else { return nil }
            stale.append(i)
            changed.append(now)
        }
        for id in changes.added {
            guard let now = flows[id] else { return nil }
            changed.append(now)
        }
        stale.sort()
        changed.sort(by: listedBefore)
        guard let last = changed.last else { return (0, []) }

        let cut = max((stale.last ?? -1) + 1, listIndex(lastSeen: last.lastSeen, id: last.id, in: list))
        var rows: [Connection] = []
        rows.reserveCapacity(cut - stale.count + changed.count)
        var next = 0, skip = 0
        for i in 0..<cut {
            if skip < stale.count, stale[skip] == i { skip += 1; continue }
            let kept = list[i]
            while next < changed.count, listedBefore(changed[next], kept) { rows.append(changed[next]); next += 1 }
            rows.append(kept)
        }
        rows.append(contentsOf: changed[next...])
        return (cut, rows)
    }

    func rebuildConnections() {
        flowChanges = FlowChanges()
        connections = flows.values.sorted(by: Self.listedBefore)
        dataVersion &+= 1
    }

    nonisolated static func listedBefore(_ a: Connection, _ b: Connection) -> Bool {
        a.lastSeen != b.lastSeen ? a.lastSeen > b.lastSeen : a.id < b.id
    }

    nonisolated static func listIndex(lastSeen: Date, id: String, in list: [Connection]) -> Int {
        var low = 0, high = list.count
        while low < high {
            let mid = (low + high) / 2
            let c = list[mid]
            if c.lastSeen != lastSeen ? c.lastSeen > lastSeen : c.id < id { low = mid + 1 } else { high = mid }
        }
        return low
    }

    private func recordFlowHistory(seconds: Double) {
        guard monitorShowsHistory else {
            if !flowHistoryRecorder.isEmpty { flowHistoryRecorder = FlowHistory() }
            if !flowHistory.isEmpty { flowHistory = [:] }
            return
        }
        if flowHistoryRecorder.add(accumulatedByFlow, seconds: seconds), flowHistory != flowHistoryRecorder.slots {
            flowHistory = flowHistoryRecorder.slots
        }
    }

    func secondTick(_ n: Int) {
        let now = Date()
        pollCall(tick: n)
        if n % 20 == 0 {
            applySchedules(at: now)
            noteOpenSchedules(at: now)
        }
        let dt = max(0.25, now.timeIntervalSince(lastTick))
        lastTick = now
        let inRate = accumulatedIn / dt, outRate = accumulatedOut / dt
        let rates = accumulatedByApp.mapValues { $0 / dt }
        if liveInRate != inRate { liveInRate = inRate }
        if liveOutRate != outRate { liveOutRate = outRate }
        if appRates != rates { appRates = rates }
        recentFlowBytes.append((accumulatedByFlow, dt))
        if recentFlowBytes.count > 3 { recentFlowBytes.removeFirst() }
        let window = recentFlowBytes.reduce(0) { $0 + $1.seconds }
        var perFlow: [String: RuleRate] = [:]
        for second in recentFlowBytes {
            for (id, moved) in second.bytes {
                let sum = perFlow[id]
                perFlow[id] = RuleRate(up: (sum?.up ?? 0) + moved.up / window, down: (sum?.down ?? 0) + moved.down / window)
            }
        }
        if flowRates != perFlow { flowRates = perFlow }
        recordFlowHistory(seconds: dt)
        accumulatedByFlow.removeAll(keepingCapacity: true)
        var ruleRateMap: [UUID: RuleRate] = [:]
        for (id, out) in accumulatedRuleOut { ruleRateMap[id] = RuleRate(up: out / dt, down: accumulatedRuleIn[id, default: 0] / dt) }
        for (id, down) in accumulatedRuleIn where ruleRateMap[id] == nil { ruleRateMap[id] = RuleRate(up: 0, down: down / dt) }
        if ruleRates != ruleRateMap { ruleRates = ruleRateMap }
        accumulatedRuleIn.removeAll(keepingCapacity: true); accumulatedRuleOut.removeAll(keepingCapacity: true)
        let itemTick = n % max(1, settings.menuBarItem.updateSeconds) == 0
        itemInterval.add(received: accumulatedIn, sent: accumulatedOut, seconds: dt)
        var itemRate = RatePoint(received: inRate, sent: outRate)
        if itemTick {
            let average = itemInterval.take()
            if settings.menuBarItem.sampling == .intervalAverage { itemRate = average }
            if menuBarInRate != itemRate.received { menuBarInRate = itemRate.received }
            if menuBarOutRate != itemRate.sent { menuBarOutRate = itemRate.sent }
        }
        let flashes = settings.menuBarItem.blockedFlash != .off && blockedSinceTick && !isBlockedFlashing
        if isBlockedFlashing != flashes { isBlockedFlashing = flashes }
        blockedSinceTick = false
        if settings.menuBarItem.graph == .fiveMinutes {
            if itemTick || speedHistory.count != MenuBarItemImage.barCount {
                let moment = clock()
                let points = MenuBarItemImage.fiveMinutes(ledger.series(.m5, now: moment), now: moment)
                if speedHistory != points { speedHistory = points }
            }
        } else if !settings.menuBarItem.drawsHistory {
            if !speedHistory.isEmpty { speedHistory = [] }
        } else if itemTick {
            speedHistory.append(itemRate)
            if speedHistory.count > MenuBarItemImage.historyLength { speedHistory.removeFirst() }
        }
        accumulatedIn = 0; accumulatedOut = 0; accumulatedByApp.removeAll(keepingCapacity: true)
        if !flowChanges.isEmpty { refreshConnections() }
        applyMatchCounts()
        let traffic = ruleTrafficSummary()
        if ruleTraffic != traffic {
            ruleTraffic = traffic
            publishTraffic()
        }
        if n % 60 == 0 { cellMinute &+= 1 }
        if n % 60 == 0, rules.contains(where: { if case .until = $0.lifetime { true } else { false } }) { clockMinute &+= 1 }
        let bucket = TrafficLedger.bucketStart(clock(), .tenSeconds)
        if bucket != tickedBucket { dataVersion &+= 1 }
        if dataVersion != tickedDataVersion {
            trafficRevision &+= 1
            tickedDataVersion = dataVersion; tickedBucket = bucket
        }
        resetDailyCounters(now: clock())
        finishRecordingIfDue(now: clock())
        publishWidgetSnapshot(now: clock(), inRate: inRate, outRate: outRate)
        if n % 5 == 0 {
            flushDirtyState()
            updateTrafficLists(now: now)
            refreshDataLimits(now: clock())
        }
        if n % 60 == 0 { housekeeping(now) }
    }

    func housekeeping(_ now: Date) {
        checkCityDatabaseUpdate(now: now)
        checkCountryDatabaseUpdate(now: now)
        refreshDueBlocklists(now: now)
        Task { [weak self] in await self?.reloadChangedImportedBlocklists() }
        endLearningIfDue(now: now)
        keepDailyBackupIfDue(now: now)
        runScheduledReportIfDue(now: now)
        extendTrackerBlocks()
        checkThreatIntelligence(now: now)
        pollTripwires(now: now)
        refreshDoHListIfDue(now: now)
        if alertFeedback.prune(before: now.addingTimeInterval(-AlertFeedbackLedger.markLifetime)) > 0 {
            persistAlertFeedback()
        }
        if findingReviews.prune(before: now.addingTimeInterval(-FindingReviewLedger.markLifetime)) > 0 {
            persistFindingReviews()
        }
        if offenseLedger.prune(before: now.addingTimeInterval(-offenseLedger.policy.lookback)) > 0 {
            persistOffenseLedger()
        }
        refreshSecurityIntelligence(now: now)
        refreshLANDevices(now: now)
        lanBonjour.advance()
        let expired = rules.filter { $0.lifetime.isExpired(at: now) }
        if !expired.isEmpty {
            let ids = Set(expired.map(\.id))
            keepEnded(expired)
            rules.removeAll { ids.contains($0.id) }
            persist(.deleteRules(Array(ids)))
            pushConfiguration()
        }
        ledger.rollUp(now: now)
        let rolledUp = ledger.takeDirty()
        let cutoffs = ledger.prune(now: now, retention: TrafficRetention(historyDays: settings.historyRetentionDays))
        persist(.prune(now: now, retentionDays: settings.historyRetentionDays, cutoffs: cutoffs, rolledUp: rolledUp))
        tlsPosture.prune(now: now)
        persist(.pruneEvidence(now: now, retentionDays: settings.evidenceRetentionDays))
        let keep = now.addingTimeInterval(-Double(max(1, settings.historyRetentionDays)) * 86_400)
        refreshConnections()
        let kept = connectionsSince(keep).count
        guard kept < connections.count else { return }
        for c in connections[kept...] { flows[c.id] = nil; dirtyFlowIDs.remove(c.id) }
        connections.removeSubrange(kept...)
        dataVersion &+= 1
    }
}

nonisolated struct FlowChanges {
    private(set) var listed: [String: Date] = [:]
    private(set) var added: Set<String> = []

    var isEmpty: Bool { listed.isEmpty && added.isEmpty }

    mutating func note(_ id: String, listedAt previous: Date?) {
        guard listed[id] == nil, !added.contains(id) else { return }
        if let previous { listed[id] = previous } else { added.insert(id) }
    }
}
