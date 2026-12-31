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
        answerNotifications()
        scheduleVerdictReevaluation()
        tasks.append(Task { [weak self] in await self?.runSelfIntegrityCheck() })
        refreshHostsAccess()
        startHostsGuard()
        startWatchers()
        applyTripwireSettings()
        refreshLocations()
        checkCityDatabaseUpdate()
        checkCountryDatabaseUpdate()
        loadStagedUpdates()
        refreshDueBlocklists()
        tasks.append(Task { [weak self] in await self?.reloadChangedImportedBlocklists() })
        if settings.learningReviewSince != nil { isLearningReviewShown = true }
        endLearningIfDue(now: clock())
        startTimers()
        guard let filter = backend else { status = .unavailable(reason: stored("Filter extension not installed")); return }
        await connect(to: filter)
    }

    private func answerNotifications() {
        SystemNotifier.requestAuthorizationIfNeeded()
        SystemNotifier.actionHandler = { [weak self] category, actionID in
            guard let self else { return }
            self.windowOpener?()
            if category == "learning" { self.isLearningReviewShown = true }
            if category == Self.newAppCategory { self.navigate(to: .quarantine) }
            switch actionID {
            case "manageRules": self.navigate(to: .rules)
            case "reviewDevices": self.navigate(to: .traffic)
            default: break
            }
        }
    }

    private func startWatchers() {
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
    }

    private func startTimers() {
        tasks.append(Task { [weak self] in
            for second in 1... {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled else { return }
                self?.secondTick(second)
            }
        })
        tasks.append(Task { [weak self] in
            try? await Task.sleep(for: .seconds(20))
            while !Task.isCancelled {
                await self?.checkSyncOffers()
                try? await Task.sleep(for: Self.syncCheckInterval)
            }
        })
    }

    private func connect(to filter: any FilterBackend) async {
        tasks.append(Task { [weak self] in for await status in filter.statusStream { self?.receive(status: status) } })
        tasks.append(Task { [weak self] in for await event in filter.connectionEvents { self?.handle(event) } })
        tasks.append(Task { [weak self] in for await sample in filter.trafficSamples { self?.handle(sample) } })
        tasks.append(Task { [weak self] in for await alert in filter.pendingAlerts { self?.enqueueAlert(alert) } })
        await filter.start()
        syncLinkWatches()
        guard !storeUnreadable else { return }
        await filter.setEnabled(filterEnabled)
        let config = guardedConfiguration(engineConfiguration)
        checkConfiguration(config)
        await deliver(config)
    }

    public func stop() async {
        captures.stop()
        for task in tasks { task.cancel() }
        tasks = []
        signatureRetry?.cancel()
        pauseExpiry?.cancel()
        networkWatcher = nil
        homeLocator = nil
        exitWatcher?.stopAll()
        exitWatcher = nil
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
}
