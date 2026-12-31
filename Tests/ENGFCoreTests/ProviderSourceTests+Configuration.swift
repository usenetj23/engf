extension ProviderSourceTests {
    static let configuration = [
        #"""
        private func refuse(_ failure: ConfigurationFault, _ configuration: FilterConfiguration) {
            let after = lock.withLock { inForce.refused(failure) }
            IPCServer.shared.report(after.fault)
            if after.needsStrict { enforceStrict(configuration) }
        }
        """#,
        #"""
        private func rebuild(from given: FilterConfiguration, as source: InForce.Source, digest: String = "",
                             previous copy: () -> FilterConfiguration? = { nil }) -> Rebuilt {
            let network = NetworkFingerprint.current()
            let (previous, way, kinds, inspectionSettings, managedInForce, refused) = lock.withLock {
                (engine, inForce.way(for: source, exitReadAt: given.exitReadAt), activeKinds, inspection.settings, managed.inForce, self.refused)
            }
            if way.isStrict {
                enforceStrict(refused ?? given)
                return .applied
            }
            let (configuration, result, restored) = ConfigurationGate.firstUsable(given, previous: copy, build: {
                ConfigurationGate.prepare($0, trustingVPN: way.trustsVPN, activeKinds: kinds, trustingExit: way.trustsExit,
                                          trustingProfile: ConfigurationGate.trustsProfile($0, currentNetwork: network),
                                          managed: managedInForce, replacing: previous,
                                          inspectionInForce: inspectionSettings, countryLookup: Self.countryLookup,
                                          validating: way.validates, digest: digest)
            })
            if let restored { IPCServer.shared.report(restored) }
            let prepared: ConfigurationGate.Prepared
            switch result {
            case .success(let built): prepared = built
            case .failure(let failure):
                refuse(failure, configuration)
                return .refused
            }
            let profileTrusted = ConfigurationGate.trustsProfile(configuration, currentNetwork: network)
            let compiled = prepared.engine
            let inspector = prepared.inspection
            lock.withLock {
                engine = compiled
                self.refused = nil
                if inForce.built(source) { pushed = configuration }
                networkFingerprint = network
                if let inspector {
                    inspection = inspector
                    IPCServer.shared.evidenceRing.setEnabled(inspector.identifies && inspector.settings.keepsEvidence)
                }
            }
            TransparentProxyProvider.rulesChanged()
            if configuration.unknownNetworkProfile != nil {
                log.info("""
                    profile: \(profileTrusted ? "chosen profile" : "fallback", privacy: .public), \
                    network identified \(NetworkFingerprint.identifies(network), privacy: .public), \
                    confirmed for it \(configuration.profileNetwork == network, privacy: .public), \
                    network \(network, privacy: .private)
                    """)
            }
            if let inspector {
                log.info("inspection: identify \(inspector.identifies, privacy: .public), \(inspector.ruleCount, privacy: .public) rules, \(inspector.skipped, privacy: .public) skipped")
            }
            cutOpenFlows(new: compiled, old: previous)
            cutUnroutedFlows(compiled)
            let notSaved = way.saves && isActive ? Self.saveConfiguration(configuration) : nil
            decideHeld(in: compiled, now: Date())
            return notSaved.map(Rebuilt.notSaved) ?? .applied
        }
        """#,
        #"""
        private func enforceStrict(_ configuration: FilterConfiguration) {
            let (previous, managedInForce) = lock.withLock { (engine, managed.inForce) }
            var configuration = configuration
            configuration.activeInterfaceKinds = lock.withLock { activeKinds }
            let strict = RuleEngine.strict(for: configuration, managed: managedInForce, countryLookup: Self.countryLookup)
            lock.withLock {
                (engine, refused) = (strict, configuration)
                inForce.strict()
            }
            log.error("no rules in force: only what the Mac needs goes through, managed rules hold")
            TransparentProxyProvider.rulesChanged()
            cutOpenFlows(new: strict, old: previous)
            decideHeld(in: strict, now: Date())
        }
        """#,
        #"""
        private func apply(_ configuration: FilterConfiguration, digest: String) {
            applying.lock()
            defer { applying.unlock() }
            let step = RevertGuard.receive(configuration, inForce: lock.withLock { pushed }, now: Date())
            switch rebuild(from: step.configuration, as: .app, digest: digest) {
            case .refused:
                return
            case .applied:
                guard isActive else { return }
                IPCServer.shared.recordApplied(digest: digest)
            case .notSaved(let reason):
                IPCServer.shared.report(ConfigurationFault(kind: .notSaved, reason: reason, digest: digest))
            }
            noteRevertStep(step)
        }
        """#,
        #"""
        private func checkRevert() {
            applying.lock()
            defer { applying.unlock() }
            if let step = lock.withLock({ refused }).flatMap({ RevertGuard.expire($0, now: Date()) }) {
                enforceStrict(step.configuration)
                noteRevertStep(step)
                return
            }
            guard let step = RevertGuard.expire(lock.withLock { pushed }, now: Date()) else { return }
            let rebuilt = rebuild(from: step.configuration, as: .reverted)
            if case .notSaved(let reason) = rebuilt { IPCServer.shared.report(ConfigurationFault(kind: .notSaved, reason: reason)) }
            guard rebuilt != .refused else { return }
            IPCServer.shared.recordApplied(digest: "")
            noteRevertStep(step)
        }
        """#,
        #"""
        private func noteRevertStep(_ step: RevertGuard.Step) {
            if let notice = step.reverted {
                let kinds = notice.kinds.map(\.rawValue).joined(separator: ", ")
                log.notice("risky change put back, not kept in time: \(kinds, privacy: .public)")
                IPCServer.shared.send(.configurationReverted(notice))
            }
            scheduleRevertCheck()
        }
        """#,
        #"""
        private func scheduleRevertCheck() {
            guard let deadline = lock.withLock({ (refused ?? pushed).revertWindow?.deadline }) else { return }
            let wait = max(0, deadline.timeIntervalSinceNow)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + wait) { [weak self] in self?.checkRevert() }
        }
        """#,
        #"""
        private func reapply(whenNeeded needed: (FilterConfiguration) -> Bool) {
            applying.lock()
            defer { applying.unlock() }
            let configuration = lock.withLock { pushed }
            guard needed(configuration) else { return }
            rebuild(from: configuration, as: .again)
        }
        """#,
        #"""
        private func restore(_ saved: FilterConfiguration, matchesSavedDigest: Bool) {
            applying.lock()
            defer { applying.unlock() }
            guard !lock.withLock({ inForce.hasApp }) else { return }
            Self.restorePrograms()
            var isMain = matchesSavedDigest
            let rebuilt = rebuild(from: Self.ready(saved), as: .saved, previous: {
                guard isMain else { return nil }
                isMain = false
                return Self.previousConfiguration()
            })
            if rebuilt != .refused {
                IPCServer.shared.noteInForce(digest: isMain ? nil : "")
                if isMain { Self.keepSwitches(of: saved) }
            }
            Self.reportListStorage(of: lock.withLock { pushed })
            scheduleRevertCheck()
        }
        """#,
        #"""
        private func retrySavedConfiguration(_ last: Loaded, told: ConfigurationFault.Kind?, since start: Date) {
            let (delay, attempts) = lock.withLock { (inForce.retry(after: last), inForce.keyAnswers) }
            guard let delay else { return }
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .seconds(delay)) { [weak self] in
                guard let self, self.isActive, !self.lock.withLock({ self.inForce.hasApp }) else { return }
                let (loaded, fault) = Self.loadConfiguration()
                guard !self.lock.withLock({ self.inForce.hasApp }) else { return }
                if let fault, fault.kind != told { IPCServer.shared.report(fault) }
                switch loaded {
                case .ready(let saved):
                    self.vaultLog.notice("The saved configuration was read on attempt \(attempts, privacy: .public)")
                    self.restore(saved, matchesSavedDigest: fault == nil)
                    guard self.lock.withLock({ self.refused == nil }) else { return }
                    IPCServer.shared.report(ConfigurationFault(kind: .keyLate, reason: FilterProblem.keyLate(seconds: Int(Date().timeIntervalSince(start).rounded(.up)))))
                case .keyUnavailable, .keyGone:
                    self.retrySavedConfiguration(loaded, told: fault?.kind, since: start)
                case .none, .damaged:
                    break
                }
            }
        }
        """#,
        #"""
        private func watchVPN() {
            pathMonitor.pathUpdateHandler = { [weak self] path in
                guard let self else { return }
                self.interfaces.forget()
                let carries = VPNState.carriesTraffic(path)
                let kinds = ActiveInterfaces.kinds(of: path)
                let key = ExitRefreshPlanner.networkKey(of: path)
                if self.lock.withLock({
                    defer { self.pathKey = key }
                    guard let old = self.pathKey, old != key else { return false }
                    self.inForce.networkChanged(at: Date())
                    return true
                }) { self.reapply { !$0.exitCountries.isEmpty || $0.unknownNetworkProfile != nil } }
                if self.lock.withLock({ let changed = self.activeKinds != kinds; self.activeKinds = kinds; return changed }) {
                    self.activityChanged()
                }
                if self.lock.withLock({ self.inForce.observeVPN(carries, at: Date()) }) { self.vpnTrustChanged() }
                guard carries else { return }
                self.pathQueue.asyncAfter(deadline: .now() + InForce.vpnDelay) { [weak self] in
                    guard let self, self.lock.withLock({ self.inForce.settleVPN(at: Date()) }) else { return }
                    self.vpnTrustChanged()
                }
            }
            pathMonitor.start(queue: pathQueue)
        }
        """#,
        #"""
        private func checkManaged() {
            let stamp = ManagedPreferences.stamp(domain: FilterIPC.appBundleID)
            guard lock.withLock({ stamp != managedStamp || managed.awaitsRelease || managed.isRetried(at: Date()) }) else { return }
            let reading = ManagedPreferences.read(domain: FilterIPC.appBundleID)
            applying.lock()
            defer { applying.unlock() }
            let previous = lock.withLock { managed }
            var state = previous
            let changed = state.take(reading, at: Date())
            lock.withLock { managed = state }
            if changed {
                guard rebuild(from: lock.withLock { pushed }, as: .managed) != .refused else {
                    lock.withLock { managed = previous }
                    return
                }
                Self.saveManagedCopy(state.payload)
            }
            lock.withLock { managedStamp = stamp }
            // One that is refused again for the same reason was told already.
            if changed || state.refusal == nil || state.refusal != previous.refusal { noteManaged(state, reading: reading) }
        }
        """#,
        #"""
        private func loadManaged() {
            let stamp = ManagedPreferences.stamp(domain: FilterIPC.appBundleID)
            let reading = ManagedPreferences.read(domain: FilterIPC.appBundleID)
            var state = ManagedState(payload: Self.loadManagedCopy())
            state.take(reading, at: Date())
            lock.withLock { (managed, managedStamp) = (state, stamp) }
            // The copy goes only once the file is known to be gone (`checkManaged`): one that cannot be read now may be read later.
            if case .valid = reading { Self.saveManagedCopy(state.payload) }
            noteManaged(state, reading: reading)
        }
        """#,
        #"""
        private func enforceManagedAlone() {
            let (settings, inspectionInForce) = lock.withLock { (managed.inForce, inspection.settings) }
            guard let settings, case .success(let prepared) = ConfigurationGate.prepare(FilterConfiguration(), trustingVPN: false, activeKinds: nil,
                                                                                         managed: settings, replacing: nil,
                                                                                         inspectionInForce: inspectionInForce, validating: false) else { return }
            lock.withLock { engine = prepared.engine }
            log.notice("no saved configuration in force: the managed rules alone apply")
        }
        """#
    ]
}
