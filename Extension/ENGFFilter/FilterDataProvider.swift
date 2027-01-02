import CryptoKit
import Foundation
@preconcurrency import NetworkExtension
import Network
import ENGFCore
import os
import Security

final class FilterDataProvider: NEFilterDataProvider, @unchecked Sendable {
    private let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "filter")
    private let resolver = AppIdentityResolver.shared
    private let interfaces = InterfaceResolver()
    private let lock = NSLock()
    private var engine = RuleEngine(FilterConfiguration()) {
        didSet {
            openFlows.rulesChanged()
            if !engine.configuration.blocklistsFollowAliases { names.forgetAliases() }
        }
    }
    private var enabled = true
    private var managed = ManagedState()
    private var managedStamp: ManagedPreferences.Stamp?
    private var inForce = InForce()
    private var refused: FilterConfiguration?
    private var pushed = FilterConfiguration()
    private var activeKinds: Set<NetworkInterface.Kind>?
    private var pathKey: String?
    private var networkFingerprint: String?
    private let applying = NSLock()
    private let pathMonitor = NWPathMonitor()
    private let pathQueue = DispatchQueue(label: "io.github.usenetj23.engf.filter.path")

    private struct Held {
        var flow: NEFilterSocketFlow
        var connection: Connection
        var alert: PendingAlert
        var pausedOnData: Bool
        var seen: SeenRequest
        var firstData: (offset: Int, bytes: Data, outbound: Bool)?
        var answer: (verdict: Verdict, byUser: Bool)?
    }

    private struct SeenRequest {
        var app: AppIdentity
        var endpoint: Endpoint
        var direction: TrafficDirection
        var interface: NetworkInterface
        var evidence: String??
        var isRelayed = false
        var isStarterDoubted = false
    }

    private var heldTimer: DispatchSourceTimer?
    private struct Open {
        var connection: Connection
        var flow: NEFilterSocketFlow
    }

    private let openFlows = OpenFlows<Open, Held>()
    private var inspection = InspectionEngine()
    private static let firstSniffBytes = 5
    private var admissionTimer: DispatchSourceTimer?
    private var flowCountLoggedAt: TimeInterval = 0
    private static let flowCountLogSeconds: TimeInterval = 60
    private var names = HostNameCache()
    private static let active = OSAllocatedUnfairLock<FilterDataProvider?>(uncheckedState: nil)
    private var scheduleTimer: DispatchSourceTimer?
    private var schedulesChecked = (at: Date(), in: TimeZone.current)
    private static let scheduleCheckSeconds = 5

    private static let countryLookup: @Sendable (String) -> String? = { IPCServer.shared.countries.countryCode(ip: $0) }

    static func noteSystemLookup(reply: Data) {
        guard let answer = DNSMessage.answers(in: reply), let provider = active.withLockUnchecked({ $0 }) else { return }
        provider.lock.withLock { provider.names.record(name: answer.name, addresses: answer.addresses, at: Date(), scope: nil) }
    }

    static func noteAliases(reply: Data, scope: () -> DNSLookupFlow.AliasScope) {
        guard let provider = active.withLockUnchecked({ $0 }), provider.lock.withLock({ provider.engine.configuration.blocklistsFollowAliases }),
              let answer = DNSMessage.answers(in: reply) else { return }
        let program: String?
        switch scope() {
        case .everyone: program = nil
        case .program(let id): program = id
        case .nobody: return
        }
        provider.lock.withLock {
            guard provider.engine.configuration.blocklistsFollowAliases else { return }
            provider.names.record(aliases: DNSMessage.aliases(in: reply), of: answer.name, at: Date(), scope: program)
        }
    }

    private func record(_ answer: DNSAnswer, in reply: Data, scope: String?) {
        let now = Date()
        names.record(name: answer.name, addresses: answer.addresses, at: now, scope: scope)
        guard engine.configuration.blocklistsFollowAliases else { return }
        names.record(aliases: DNSMessage.aliases(in: reply), of: answer.name, at: now, scope: scope)
    }

    private func aliases(of hosts: [String?], scope: String, at now: Date) -> [String: [String]] {
        lock.withLock {
            guard engine.configuration.blocklistsFollowAliases else { return [:] }
            return hosts.compactMap { $0.map(DomainName.normalize) }.reduce(into: [:]) { found, host in
                let known = names.aliases(of: host, at: now, scope: scope)
                if !known.isEmpty { found[host] = known }
            }
        }
    }

    static func aliases(of hosts: [String?], scope: String, at now: Date) -> [String: [String]] {
        active.withLockUnchecked({ $0 })?.aliases(of: hosts, scope: scope, at: now) ?? [:]
    }

    static func routingEngine() -> RuleEngine? {
        guard let provider = active.withLockUnchecked({ $0 }) else { return nil }
        return provider.lock.withLock { provider.isSwitchedOn ? provider.engine : nil }
    }

    static func takeVPNAdmission(_ id: UUID) -> Bool {
        guard let provider = active.withLockUnchecked({ $0 }) else { return false }
        return provider.lock.withLock { provider.openFlows.proxyTakes(id) }
    }

    static func declineUnlessAdmitted(_ id: UUID) -> Bool {
        guard let provider = active.withLockUnchecked({ $0 }) else { return false }
        return provider.lock.withLock { provider.openFlows.proxyDeclines(id, clock: AdmissionClock.now) }
    }

    static func proxyStartedIntercepting() {
        guard let provider = active.withLockUnchecked({ $0 }) else { return }
        let current = provider.lock.withLock { provider.engine }
        provider.cutUnroutedFlows(current)
    }

    private func watchAdmissions() {
        guard admissionTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(200))
        timer.setEventHandler { [weak self] in self?.dropUntakenAdmissions() }
        admissionTimer = timer
        timer.resume()
    }

    private func dropUntakenAdmissions() {
        let late = lock.withLock { () -> [(id: UUID, item: Open)] in
            let clock = AdmissionClock.now
            let late = openFlows.overdue(clock: clock)
            if !openFlows.hasAdmissions { admissionTimer?.cancel(); admissionTimer = nil }
            return late
        }
        var count = 0
        for (id, item) in late {
            guard !TransparentProxyProvider.relays(filterFlow: id) else { lock.withLock { openFlows.clearLate(id) }; continue }
            end(id, item.flow)
            count += 1
        }
        if count > 0 { log.error("dropped \(count, privacy: .public) connections let through a VPN that the routing proxy did not take") }
    }

    static func hostAttribution(claimed: String?, address: String, scope: String?, at now: Date) -> HostAttribution {
        guard let provider = active.withLockUnchecked({ $0 }) else { return HostAttribution(primary: claimed) }
        return provider.lock.withLock { HostAttribution.resolve(claimed: claimed, address: address, names: provider.names, scope: scope, at: now) }
    }


    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        if let directory = Self.storageURL,
           ProtectedFile.removeLeftovers(in: directory) + ProtectedFile.removeLeftovers(in: directory.appendingPathComponent(IPCServer.blocklistFolder)) > 0 {
            vaultLog.notice("Removed files an interrupted write left behind")
        }
        lock.withLock { inForce.starts() }
        loadManaged()
        Self.defineUnlockRight(log: log)
        let (loaded, fault) = Self.loadConfiguration()
        if let fault { IPCServer.shared.report(fault) }
        IPCServer.shared.noteInForce(digest: loaded.isInForce(fault) ? nil : loaded.hasNoRules ? ConfigurationWatch.noRules : "")
        switch loaded {
        case .ready(let saved):
            let network = NetworkFingerprint.current()
            let (inspectionInForce, managedInForce) = lock.withLock { networkFingerprint = network; return (inspection.settings, managed.inForce) }
            let start = ConfigurationGate.firstUsable(Self.ready(saved), previous: { fault == nil ? Self.previousConfiguration() : nil }, build: {
                ConfigurationGate.prepare($0, trustingVPN: false, activeKinds: nil, trustingExit: false,
                                          trustingProfile: ConfigurationGate.trustsProfile($0, currentNetwork: network),
                                          managed: managedInForce, replacing: nil,
                                          inspectionInForce: inspectionInForce, countryLookup: Self.countryLookup, validating: false)
            })
            if let restored = start.restored {
                vaultLog.error("The saved configuration did not build; its previous copy is in force")
                IPCServer.shared.report(restored)
                IPCServer.shared.noteInForce(digest: "")
            }
            Self.reportListStorage(of: start.configuration)
            switch start.built {
            case .success(let prepared):
                if fault == nil, start.restored == nil { Self.keepSwitches(of: saved) }
                lock.withLock {
                    pushed = start.configuration
                    engine = prepared.engine
                    _ = inForce.built(.saved)
                    if let inspector = prepared.inspection {
                        inspection = inspector
                        IPCServer.shared.evidenceRing.setEnabled(inspector.identifies && inspector.settings.keepsEvidence)
                    }
                }
            case .failure(let failure):
                vaultLog.error("No saved configuration did build; only what the Mac needs goes through until the app sends rules")
                IPCServer.shared.noteInForce(digest: ConfigurationWatch.noRules)
                refuse(failure, start.configuration)
            }
        case .keyUnavailable:
            vaultLog.error("The key for the saved configuration cannot be read; trying again shortly")
            enforceStrict(Self.lastSwitches())
        case .keyGone:
            vaultLog.error("The Keychain has no key for the saved configuration; asking again for a short time")
            enforceStrict(Self.lastSwitches())
        case .damaged:
            enforceStrict(Self.lastSwitches())
        case .none:
            enforceManagedAlone()
        }
        Self.restorePrograms()
        resolver.whenProgramIsNew { [weak self] in self?.saveProgramsSoon() }
        Self.active.withLockUnchecked { $0 = self }
        retrySavedConfiguration(loaded, told: fault?.kind, since: Date())
        let server = IPCServer.shared
        server.control.attach(onConfiguration: { [weak self] config, digest in self?.apply(config, digest: digest) },
                              onEnabled: { [weak self] on in
                                  self?.lock.withLock { self?.enabled = on }
                                  TransparentProxyProvider.rulesChanged()
                              })
        server.onResolve = { [weak self] id, allow, origin in self?.resolve(id, allow: allow, origin: origin) }
        server.onClientChange = { [weak self] connected in self?.appConnected(connected) }
        server.waitingAlerts = { [weak self] in
            guard let self else { return [] }
            return self.lock.withLock { self.openFlows.allWaiting.map(\.item.alert) }.sorted { $0.createdAt < $1.createdAt }
        }

        for name in ["flows.recording", "record-flows"] { try? Self.storageURL.map { try FileManager.default.removeItem(at: $0.appendingPathComponent(name)) } }
        ProcessLink.shared.start()
        watchSchedules()
        watchVPN()
        checkRevert()
        scheduleRevertCheck()

        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        nonisolated(unsafe) let done = completionHandler
        apply(settings) { [log] error in
            if let error { log.error("apply settings failed: \(error.localizedDescription, privacy: .public)") }
            done(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Self.active.withLockUnchecked { $0 = nil }
        TransparentProxyProvider.rulesChanged()
        lock.withLock { scheduleTimer?.cancel(); scheduleTimer = nil; admissionTimer?.cancel(); admissionTimer = nil }
        pathMonitor.cancel()
        let pending = lock.withLock { () -> [UUID] in
            heldTimer?.cancel(); heldTimer = nil
            return openFlows.allWaiting.map(\.alert)
        }
        for id in pending { letGo(id) }
        IPCServer.shared.releaseTraffic()
        completionHandler()
    }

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

    private func activityChanged() {
        reapply { $0.rules.contains(where: { $0.condition.whileInterface != nil }) }
    }

    private func vpnTrustChanged() {
        reapply { $0.noVPNProfile != nil }
    }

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

    private func noteRevertStep(_ step: RevertGuard.Step) {
        if let notice = step.reverted {
            let kinds = notice.kinds.map(\.rawValue).joined(separator: ", ")
            log.notice("risky change put back, not kept in time: \(kinds, privacy: .public)")
            IPCServer.shared.send(.configurationReverted(notice))
        }
        scheduleRevertCheck()
    }

    private func scheduleRevertCheck() {
        guard let deadline = lock.withLock({ (refused ?? pushed).revertWindow?.deadline }) else { return }
        let wait = max(0, deadline.timeIntervalSinceNow)
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + wait) { [weak self] in self?.checkRevert() }
    }

    private func reapply(whenNeeded needed: (FilterConfiguration) -> Bool) {
        applying.lock()
        defer { applying.unlock() }
        let configuration = lock.withLock { pushed }
        guard needed(configuration) else { return }
        rebuild(from: configuration, as: .again)
    }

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

    private var vaultLog: Logger { Self.vaultLog }

    private var isActive: Bool { Self.active.withLockUnchecked { $0 } === self }

    private enum Rebuilt: Equatable { case refused, applied, notSaved(String) }

    @discardableResult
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

    private func refuse(_ failure: ConfigurationFault, _ configuration: FilterConfiguration) {
        let after = lock.withLock { inForce.refused(failure) }
        IPCServer.shared.report(after.fault)
        if after.needsStrict { enforceStrict(configuration) }
    }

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

    private func decideHeld(in engine: RuleEngine, now: Date) {
        for (id, item) in lock.withLock({ openFlows.lookThroughWaiting() }) {
            let verdict = reconsider(item, in: engine, now: now)
            if verdict.action != .ask, lock.withLock({ openFlows.claim(id) }) { finish(id, verdict: verdict) }
        }
    }

    private func reconsider(_ item: Held, in engine: RuleEngine, now: Date) -> Verdict {
        let id = item.flow.identifier
        let (chosen, verdict) = routedVerdict(item.seen, flow: item.flow, in: engine, now: now, heldAlert: item.alert.id)
        if chosen.vpnRule == nil { lock.withLock { if openFlows.waiting(item.alert.id) != nil { openFlows.forgetAdmission(id) } } }
        if item.alert.suspicion != nil, verdict.action == .allow { return item.connection.verdict }
        guard verdict.action == .allow, chosen.vpnRule == nil, killSwitchHolds(item, in: engine, now: now) else { return verdict }
        return Verdict(action: .deny, source: verdict.source, reason: "Blocked: its route is unavailable")
    }

    private func killSwitchHolds(_ item: Held, in engine: RuleEngine, now: Date) -> Bool {
        let id = item.flow.identifier
        guard engine.hasKillSwitchRoutes, TransparentProxyProvider.isRunning, !TransparentProxyProvider.relays(filterFlow: id),
              !lock.withLock({ openFlows.awaitsProxy(id) }) else { return false }
        let vpn = TransparentProxyProvider.vpnRouting()
        let request = ConnectionRequest(app: item.seen.app, endpoint: item.seen.endpoint, direction: item.seen.direction, interface: item.seen.interface)
        let holds = RoutingTable.shouldEndUnrelayed(request, alternativeHost: item.seen.evidence, in: engine, now: now, vpn: vpn)
        return holds
    }

    private func settle(_ item: Held, allowing: Bool, in engine: RuleEngine, now: Date) -> (decided: Verdict?, allow: Bool, ask: Verdict) {
        let verdict = reconsider(item, in: engine, now: now)
        guard verdict.action == .ask else { return (verdict, verdict.action == .allow, verdict) }
        return (nil, allowing && !engine.requiresAllow(verdict), verdict)
    }

    private func cutOpenFlows(new: RuleEngine, old: RuleEngine) {
        let now = Date()
        cutOpenFlows { OpenFlowCut.applies(to: $0, new: new, old: old, now: now) }
    }

    private func watchSchedules() {
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        let interval = DispatchTimeInterval.seconds(Self.scheduleCheckSeconds)
        timer.schedule(deadline: .now() + interval, repeating: interval, leeway: .seconds(1))
        timer.setEventHandler { [weak self] in
            self?.checkManaged()
            self?.checkNetwork()
            self?.checkSchedules()
            self?.checkRevert()
            self?.logFlows()
        }
        lock.withLock { scheduleTimer?.cancel(); scheduleTimer = timer; schedulesChecked = (Date(), .current) }
        timer.resume()
    }


    private func loadManaged() {
        let stamp = ManagedPreferences.stamp(domain: FilterIPC.appBundleID)
        let reading = ManagedPreferences.read(domain: FilterIPC.appBundleID)
        var state = ManagedState(payload: Self.loadManagedCopy())
        state.take(reading, at: Date())
        lock.withLock { (managed, managedStamp) = (state, stamp) }
        if case .valid = reading { Self.saveManagedCopy(state.payload) }
        noteManaged(state, reading: reading)
    }

    private func enforceManagedAlone() {
        let (settings, inspectionInForce) = lock.withLock { (managed.inForce, inspection.settings) }
        guard let settings, case .success(let prepared) = ConfigurationGate.prepare(FilterConfiguration(), trustingVPN: false, activeKinds: nil,
                                                                                     managed: settings, replacing: nil,
                                                                                     inspectionInForce: inspectionInForce, validating: false) else { return }
        lock.withLock { engine = prepared.engine }
        log.notice("no saved configuration in force: the managed rules alone apply")
    }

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
        if changed || state.refusal == nil || state.refusal != previous.refusal { noteManaged(state, reading: reading) }
    }

    static var managedPayload: Data? {
        active.withLockUnchecked { $0 }.flatMap { provider in provider.lock.withLock { provider.managed.payload } }
    }

    private func noteManaged(_ state: ManagedState, reading: ManagedPreferences.Reading) {
        guard case .refused(let reason) = reading else {
            log.info("managed settings: \(state.inForce == nil ? "none" : "in force", privacy: .public)")
            return
        }
        let kept = state.inForce == nil ? "none are in force" : "the last valid ones stay in force"
        log.error("managed settings refused, \(kept, privacy: .public): \(reason, privacy: .public)")
        IPCServer.shared.report(ConfigurationFault(kind: .managedRefused, reason: reason))
    }

    private static let managedCopyName = "managed.json"

    private static func defineUnlockRight(log: Logger) {
        var ref: AuthorizationRef?
        guard AuthorizationCreate(nil, nil, [], &ref) == errAuthorizationSuccess, let ref else { return }
        defer { AuthorizationFree(ref, [.destroyRights]) }
        let status = AuthorizationRightSet(ref, ManagedPreferences.unlockRight, ManagedPreferences.unlockRightRule as CFDictionary,
                                           "eNGF wants to unlock settings your organization manages." as CFString, nil, nil)
        if status != errAuthorizationSuccess { log.error("could not define the unlock right: \(status, privacy: .public)") }
        var definition: CFDictionary?
        if AuthorizationRightGet(ManagedPreferences.unlockRight, &definition) != errAuthorizationSuccess
            || !ManagedPreferences.isSound(unlockRight: definition as? [String: Any] ?? [:]) {
            log.error("the unlock right is not the one this filter defines: the app unlocks nothing")
        }
    }

    private static func loadManagedCopy() -> Data? {
        guard let url = storageURL?.appendingPathComponent(managedCopyName),
              let data = try? Data(contentsOf: url), data.count <= ManagedPreferences.maximumBytes else { return nil }
        return data
    }

    private static func saveManagedCopy(_ payload: Data?) {
        guard let directory = storageURL else { return }
        let url = directory.appendingPathComponent(managedCopyName)
        guard let payload else {
            try? FileManager.default.removeItem(at: url)
            return
        }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        do { try ProtectedFile.write(payload, to: url) } catch {
            vaultLog.error("The managed settings were not saved: \(error.reason, privacy: .public)")
        }
    }

    static var keptOnRemoval: Set<String> {
        let holds: Bool
        if let provider = active.withLockUnchecked({ $0 }) {
            holds = provider.lock.withLock { provider.managed.inForce != nil }
        } else {
            holds = storageURL.map { FileManager.default.fileExists(atPath: $0.appendingPathComponent(managedCopyName).path) } ?? false
        }
        return holds ? [managedCopyName] : []
    }

    private func checkNetwork() {
        let (configuration, built) = lock.withLock { (pushed, networkFingerprint) }
        guard configuration.unknownNetworkProfile != nil, NetworkFingerprint.current() != built else { return }
        reapply { $0.unknownNetworkProfile != nil }
    }

    private func checkSchedules() {
        applying.lock()
        defer { applying.unlock() }
        let now = Date(), zoneNow = Schedule.readTimeZone()
        let (current, since, zone) = lock.withLock { () -> (RuleEngine, Date, TimeZone) in
            let last = schedulesChecked
            schedulesChecked = (now, zoneNow)
            return (engine, last.at, last.in)
        }
        let moved = current.moved(since: since, in: zone, now: now)
        if !moved.isDisjoint(with: [.schedules, .timedRule, .pause]) { decideHeld(in: current, now: now) }
        guard !moved.isDisjoint(with: [.schedules, .pause, .route]) else { return }
        TransparentProxyProvider.rulesChanged()
        cutUnroutedFlows(current, now: now)
        guard !moved.isDisjoint(with: [.schedules, .pause]) else { return }
        cutOpenFlows { OpenFlowCut.applies(to: $0, engine: current, since: since, in: zone, now: now, moved: moved) }
    }

    private func cutUnroutedFlows(_ current: RuleEngine, now: Date = Date()) {
        guard current.hasRelayRules, TransparentProxyProvider.isRunning else { return }
        let open = lock.withLock { openFlows.lookThrough() }
        let ownPID = getpid()
        var count = 0
        let vpn = TransparentProxyProvider.vpnRouting()
        for (id, item) in open where item.connection.direction == .outgoing {
            let (flow, c) = (item.flow, item.connection)
            if Self.processID(of: flow) == ownPID || TransparentProxyProvider.relays(filterFlow: id) { continue }
            let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
            guard RoutingTable.shouldEndUnrelayed(request, in: current, now: now, vpn: vpn) else { continue }
            end(id, flow)
            count += 1
        }
        if count > 0 { log.info("asked to end \(count) open connections that a kill switch now routes") }
    }

    private static func processID(of flow: NEFilterFlow) -> pid_t? {
        guard let token = flow.sourceProcessAuditToken, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        return audit_token_to_pid(token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) })
    }

    private static func isRelayed(_ flow: NEFilterFlow, to remote: (ip: String, port: UInt16), direction: TrafficDirection, interface: NetworkInterface) -> Bool {
        guard direction == .outgoing, let flow = flow as? NEFilterSocketFlow, processID(of: flow) == getpid() else { return false }
        return TransparentProxyProvider.passes.holds(address: remote.ip, name: flow.remoteHostname, port: remote.port,
                                                     isUDP: flow.socketProtocol == IPPROTO_UDP, interface: interface.name)
    }

    private static func request(again flow: NEFilterFlow, _ c: Connection) -> ConnectionRequest {
        var request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
        request.isRelayed = isRelayed(flow, to: (c.endpoint.ip, c.endpoint.port), direction: c.direction, interface: c.interface)
        return request
    }

    private func cutOpenFlows(where applies: (ConnectionRequest) -> Bool) {
        let open = lock.withLock { openFlows.lookThrough() }
        var count = 0
        for (id, item) in open {
            let (flow, c) = (item.flow, item.connection)
            guard applies(Self.request(again: flow, c)) else { continue }
            end(id, flow)
            count += 1
        }
        if count > 0 { log.info("asked to end \(count) open connections for a temporary or scheduled deny") }
    }


    private enum Decision {
        case allow(Connection)
        case deny(Connection)
        case ask(Connection, PendingAlert, seen: SeenRequest, suspect: UUID? = nil)
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow, isFiltering else { return .allow() }
        guard let remote = Self.remote(of: socketFlow) else { return waitForData(flow) }
        var judgements = 0
        while true {
            guard mayJudge(&judgements) else {
                forgetDropped(flow, hadData: false)
                return .drop()
            }
            switch decide(socketFlow, remote: remote) {
            case .allow(let connection):
                let opening = track(socketFlow, connection)
                if opening == .stale { continue }
                return letThrough(socketFlow, connection)
            case .deny(let connection):
                forgetDropped(flow, hadData: false)
                reportBlocked(connection)
                return .drop()
            case .ask(let connection, let alert, let seen, let suspect):
                if connection.endpoint.host == nil, connection.endpoint.isAddressUnknown {
                    log.info("no address or name yet, waiting for data before asking (\(connection.endpoint.transport.rawValue, privacy: .public))")
                    return waitForData(flow)
                }
                let unanswered: Verdict
                switch hold(socketFlow, connection, alert, pausedOnData: false, seen: seen, suspect: suspect) {
                case .held: return watched(.pause(), alert.id)
                case .stale: continue
                case .full(let verdict): unanswered = verdict
                }
                var answered = connection
                answered.verdict = unanswered
                guard unanswered.action != .deny else {
                    forgetDropped(flow, hadData: false)
                    reportBlocked(answered)
                    return .drop()
                }
                let opening = track(socketFlow, answered)
                if opening == .stale { continue }
                return letThrough(socketFlow, answered)
            }
        }
    }

    private func mayPass(_ flow: NEFilterFlow) -> Bool {
        lock.withLock { openFlows.mayPass(flow.identifier) }
    }

    private func mayJudge(_ judgements: inout Int) -> Bool {
        judgements += 1
        if judgements == 11 { log.error("a flow was judged 10 times, and other rules came into force each time") }
        guard judgements > FilterLimits.judgements else { return true }
        log.fault("a flow was refused: other rules came into force each of the \(FilterLimits.judgements, privacy: .public) times it was judged")
        return false
    }

    private func waitForData(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        let isClosed = lock.withLock { openFlows.postpone(flow.identifier) }
        guard !isClosed else {
            return .drop()
        }
        return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: 1,
                                                 filterOutbound: true, peekOutboundBytes: 1))
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        Self.measured("outbound", flow) { Self.reporting(dataVerdict(flow, offset: offset, bytes: readBytes, outbound: true)) }
    }

    private static let signposter = OSSignposter(subsystem: FilterIPC.extensionBundleID, category: "datapath")

    private static func measured<T>(_ name: StaticString, _ flow: NEFilterFlow, _ work: () -> T) -> T {
        guard signposter.isEnabled else { return work() }
        return signposter.withIntervalSignpost(name, id: signposter.makeSignpostID(from: flow), around: work)
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        Self.measured("inbound", flow) { Self.reporting(dataVerdict(flow, offset: offset, bytes: readBytes, outbound: false)) }
    }

    private func dataVerdict(_ flow: NEFilterFlow, offset: Int, bytes: Data, outbound: Bool) -> NEFilterDataVerdict {
        let reader = lock.withLock {
            openFlows.look(flow.identifier, offset: offset, count: bytes.count, outbound: outbound, now: ProcessInfo.processInfo.systemUptime)
        }
        switch reader {
        case .step(let step): return verdict(step, for: flow)
        case .inspection: return inspect(flow, offset: offset, bytes: bytes, outbound: outbound) ?? restVerdict(flow, count: bytes.count)
        case .serverName: return judgeServerName(flow, offset: offset, bytes: bytes) ?? restVerdict(flow, count: bytes.count)
        case .judgement: return decideDeferred(flow, offset: offset, bytes: bytes, outbound: outbound)
        case .lookup: return readLookup(flow, bytes: bytes, outbound: outbound)
        case .rest: return restVerdict(flow, count: bytes.count)
        }
    }

    private func restVerdict(_ flow: NEFilterFlow, count: Int) -> NEFilterDataVerdict {
        restVerdict(rest(of: flow), flow, count: count)
    }

    private func rest(of flow: NEFilterFlow) -> FlowRest {
        let id = flow.identifier
        let rest = lock.withLock { openFlows.rest(id, relays: false) }
        guard rest == .drop, TransparentProxyProvider.relays(filterFlow: id) else { return rest }
        return lock.withLock { openFlows.rest(id, relays: true) }
    }

    private func leave(_ flow: NEFilterFlow) -> NEFilterDataVerdict {
        let isNamed = lock.withLock { openFlows.readers(of: flow.identifier).contains(.named) }
        return isNamed ? NEFilterDataVerdict(passBytes: Int.max, peekBytes: 0) : .allow()
    }

    private func restVerdict(_ rest: FlowRest, _ flow: NEFilterFlow, count: Int) -> NEFilterDataVerdict {
        switch rest {
        case .allow: return leave(flow)
        case .passAndWatch: return NEFilterDataVerdict(passBytes: count, peekBytes: 1)
        case .passAndReadAll: return NEFilterDataVerdict(passBytes: count, peekBytes: Int.max)
        case .refused: return .drop()
        case .drop:
            log.error("dropped a connection let through a VPN that the routing proxy did not take")
            if let ended = forgetDropped(flow, hadData: true) {
                IPCServer.shared.send(.closed(id: ended, at: Date()))
            }
            return .drop()
        }
    }

    private func readLookup(_ flow: NEFilterFlow, bytes: Data, outbound: Bool) -> NEFilterDataVerdict {
        let id = flow.identifier
        if outbound, let query = DNSMessage.query(in: bytes) {
            lock.withLock { openFlows.asked(id, query) }
        } else if !outbound, let answer = DNSMessage.answers(in: bytes) {
            lock.withLock {
                guard openFlows.isAnswer(id, answer.id, name: answer.name), let app = openFlows[id]?.connection.app else { return }
                let scope = DNSLookupFlow.isSystemResolver(app) ? nil : app.id
                record(answer, in: bytes, scope: scope)
            }
        }
        return restVerdict(flow, count: bytes.count)
    }

    private func shouldReadName(of connection: Connection) -> Bool {
        lock.withLock { engine.configuration.readServerNames } && connection.direction == .outgoing
            && (connection.endpoint.transport == .tcp || connection.endpoint.transport.wireProtocol == .udp)
    }

    private func letThrough(_ flow: NEFilterSocketFlow, _ connection: Connection) -> NEFilterNewFlowVerdict {
        let peek = startReading(flow, connection)
        guard mayPass(flow) else {
            return .drop()
        }
        guard let peek else { return Self.reporting(.allow()) }
        return Self.reporting(.filterDataVerdict(withFilterInbound: peek.inbound > 0, peekInboundBytes: peek.inbound,
                                                 filterOutbound: true, peekOutboundBytes: peek.outbound))
    }

    private func startReading(_ flow: NEFilterSocketFlow, _ connection: Connection) -> (inbound: Int, outbound: Int)? {
        if Self.isDNSLookup(flow, connection) {
            lock.withLock { openFlows.readLookups(flow.identifier) }
            return (Int.max, Int.max)
        }
        let readsName = shouldReadName(of: connection)
        let counts = connection.endpoint.transport == .tcp
        if readsName { lock.withLock { openFlows.readName(flow.identifier) } }
        if beginInspecting(flow, readsName: readsName && counts) {
            return (ProtocolIdentifier.maximumBytes, readsName && !counts ? Int.max : ProtocolIdentifier.maximumBytes)
        }
        let awaitsProxy = lock.withLock { openFlows.awaitsProxy(flow.identifier) }
        guard readsName || counts || awaitsProxy else { return nil }
        lock.withLock {
            guard counts else { return }
            openFlows.start(flow.identifier, now: ProcessInfo.processInfo.systemUptime, outbound: !readsName)
        }
        return (counts ? 1 : 0, !readsName ? 1 : counts ? Self.firstSniffBytes : Int.max)
    }

    @discardableResult
    private func forgetDropped(_ flow: NEFilterFlow, hadData: Bool) -> String? {
        lock.withLock {
            let ended = openFlows.drop(flow.identifier, hadData: hadData)
            return ended?.connection.id
        }
    }

    private func end(_ id: UUID, _ flow: NEFilterSocketFlow) {
        noteCut(id)
        update(flow, using: .drop(), for: .any)
    }

    private func noteCut(_ id: UUID) {
        lock.withLock {
            guard let ended = openFlows.cut(id)?.connection.id else { return }
            IPCServer.shared.send(.closed(id: ended, at: Date()))
        }
    }

    private func logFlows() {
        let now = ProcessInfo.processInfo.systemUptime
        guard let sizes = lock.withLock({ () -> (open: Int, counted: Int, overCapacity: Int, judged: Int, talks: Int, read: Int, awaitingProxy: Int, held: Int)? in
            guard now - flowCountLoggedAt >= Self.flowCountLogSeconds else { return nil }
            flowCountLoggedAt = now
            return openFlows.sizes
        }) else { return }
        log.debug("flows: \(sizes.open, privacy: .public) open, \(sizes.counted, privacy: .public) counted, \(sizes.judged, privacy: .public) judged, \(sizes.talks, privacy: .public) with a peer, \(sizes.read, privacy: .public) read, \(sizes.awaitingProxy, privacy: .public) for the proxy, \(sizes.held, privacy: .public) held")
        if sizes.overCapacity > 0 { log.error("\(sizes.overCapacity, privacy: .public) open flows beyond the limit, none cut or quiet long enough to forget") }
    }

    static func trackedApp(filterFlow: UUID) -> AppIdentity? {
        guard let provider = active.withLockUnchecked({ $0 }) else { return nil }
        return provider.lock.withLock { provider.openFlows[filterFlow]?.connection.app }
    }

    private func passCounting(_ flow: NEFilterFlow, offset: Int, count: Int, outbound: Bool) -> NEFilterDataVerdict {
        verdict(lock.withLock {
            openFlows.pass(flow.identifier, offset: offset, count: count, outbound: outbound, now: ProcessInfo.processInfo.systemUptime)
        }, for: flow)
    }

    private func verdict(_ step: OpenFlows<Open, Held>.Step, for flow: NEFilterFlow) -> NEFilterDataVerdict {
        switch step {
        case .pass(let bytes): return NEFilterDataVerdict(passBytes: bytes, peekBytes: 1)
        case .letGo: return .allow()
        case .drop: return .drop()
        }
    }

    private enum NameStep { case drop(NEFilterDataVerdict), needs(Int), done }

    private func readServerName(_ flow: NEFilterFlow, offset: Int, bytes: Data) -> (step: NameStep, isDatagram: Bool)? {
        guard let (open, before) = lock.withLock({ openFlows.nameReader(of: flow.identifier) }) else { return nil }
        var reader = before
        let isDatagram = open.connection.endpoint.transport.wireProtocol == .udp
        let result = isDatagram ? reader.read(datagram: [UInt8](bytes)) : reader.read([UInt8](bytes), at: offset)
        let needed: Int? = if case .needsBytes(let count) = result { count } else { nil }
        let goesOn = lock.withLock { openFlows.nameWasRead(flow.identifier, reader, needsMore: needed != nil) }
        if case .name(let name) = result, let verdict = blockByName(flow, open.connection, name: name) { return (.drop(verdict), isDatagram) }
        return (goesOn ? needed.map(NameStep.needs) ?? .done : .done, isDatagram)
    }

    private func judgeServerName(_ flow: NEFilterFlow, offset: Int, bytes: Data) -> NEFilterDataVerdict? {
        guard let (step, isDatagram) = readServerName(flow, offset: offset, bytes: bytes) else { return nil }
        switch step {
        case .drop(let verdict): return verdict
        case .needs(let needed) where !isDatagram: return NEFilterDataVerdict(passBytes: 0, peekBytes: needed)
        case .needs:
            let rest = rest(of: flow)
            return rest == .refused || rest == .drop ? restVerdict(rest, flow, count: bytes.count) : restVerdict(.passAndReadAll, flow, count: bytes.count)
        case .done: return isDatagram ? nil : passCounting(flow, offset: offset, count: bytes.count, outbound: true)
        }
    }

    private func blockByName(_ flow: NEFilterFlow, _ unnamed: Connection, name: String) -> NEFilterDataVerdict? {
        var connection = unnamed
        let request = Self.request(again: flow, connection)
        let known = aliases(of: [name], scope: connection.app.id, at: Date())[name] ?? []
        guard let verdict = ServerNameSniffer.denial(of: request, named: name, aliases: known, engine: lock.withLock { engine }) else { return nil }
        connection.endpoint.host = name
        connection.id = Connection.makeID(app: connection.app, endpoint: connection.endpoint, direction: connection.direction)
        connection.verdict = verdict
        if let unnamedID = forgetDropped(flow, hadData: true) {
            IPCServer.shared.send(.closed(id: unnamedID, at: Date()))
        }
        reportBlocked(connection)
        return .drop()
    }


    private func shouldInspect(_ flow: NEFilterFlow) -> Bool {
        guard let socket = flow as? NEFilterSocketFlow,
              socket.socketProtocol == IPPROTO_TCP || socket.socketProtocol == IPPROTO_UDP else { return false }
        return lock.withLock { inspection.identifies }
    }

    private func beginInspecting(_ flow: NEFilterFlow, readsName: Bool) -> Bool {
        guard shouldInspect(flow) else { return false }
        return lock.withLock {
            guard openFlows.inspect(flow.identifier, readsName: readsName) else { return false }
            return true
        }
    }

    private func readFirstData(_ flow: NEFilterSocketFlow, _ connection: Connection, offset: Int, bytes: Data, outbound: Bool) -> NEFilterDataVerdict {
        let verdict: NEFilterDataVerdict
        if Self.isDNSLookup(flow, connection) {
            lock.withLock { openFlows.readLookups(flow.identifier) }
            verdict = readLookup(flow, bytes: bytes, outbound: outbound)
        } else {
            if shouldReadName(of: connection) { lock.withLock { openFlows.readName(flow.identifier) } }
            let isInspected = beginInspecting(flow, readsName: false)
            verdict = (isInspected ? inspect(flow, offset: offset, bytes: bytes, outbound: outbound) : nil)
                ?? (outbound ? judgeServerName(flow, offset: offset, bytes: bytes) : nil) ?? restVerdict(flow, count: bytes.count)
        }
        return mayPass(flow) ? verdict : .drop()
    }

    private func inspect(_ flow: NEFilterFlow, offset: Int, bytes: Data, outbound: Bool) -> NEFilterDataVerdict? {
        guard let (open, slot, readsName) = lock.withLock({ openFlows.inspection(of: flow.identifier) }) else { return nil }
        let (engine, configuration, filtering) = lock.withLock { (inspection, self.engine.configuration, isSwitchedOn && self.engine.configuration.filterEnabled) }
        let mayDrop = filtering && !configuration.monitorOnly && !(configuration.pause?.isCurrent(at: Date()) ?? false)
        let connection = open.connection
        if engine.settings.keepsEvidence {
            IPCServer.shared.evidenceRing.record(id: connection.id, host: connection.endpoint.displayHost, port: connection.servicePort,
                                                 outbound: outbound, offset: offset, bytes: [UInt8](bytes.prefix(FindingEvidence.maximumBytes)))
        }
        let limit = readsName || engine.settings.readsTlsPostureInForce ? 5 + ProtocolIdentifier.maximumRecord : ProtocolIdentifier.maximumBytes
        let patternObjects = mayDrop && engine.settings.identifies ? patterns(for: connection, of: flow) : []
        let (step, finished) = slot.withLock { state -> (FlowInspection.Step, Bool) in
            var current = state ?? FlowInspection(endpoints(of: flow, connection), outboundLimit: limit,
                                                  exemptsUnrecognised: connection.app.signing.kind == .appleSystem,
                                                  bytePatterns: patternObjects,
                                                  exemptsPrevention: engine.settings.exemptsFromPrevention(connection.app))
            state = nil
            let before = current.revision
            let step = current.consume([UInt8](bytes.prefix(limit)), at: offset, outbound: outbound, engine: engine, mayDrop: mayDrop)
            state = current
            if current.revision != before {
                IPCServer.shared.send(.inspected(current.report(connectionID: connection.id, flow: flow.identifier, host: connection.endpoint.displayHost)))
            }
            if case .drop = step { return (step, true) }
            if case .dropMismatch = step { return (step, true) }
            if case .dropPattern = step { return (step, true) }
            if case .dropWeakTls = step { return (step, true) }
            return (step, current.isFinished)
        }
        if finished { lock.withLock { openFlows.endInspection(flow.identifier) } }
        let readsStream = outbound && connection.endpoint.transport == .tcp
        switch step {
        case .peek(let needed):
            guard readsStream, let (named, _) = readServerName(flow, offset: offset, bytes: bytes) else { return NEFilterDataVerdict(passBytes: 0, peekBytes: needed) }
            switch named {
            case .drop(let verdict): return verdict
            case .needs(let more): return NEFilterDataVerdict(passBytes: 0, peekBytes: max(needed, more))
            case .done: return NEFilterDataVerdict(passBytes: 0, peekBytes: needed)
            }
        case .drop(let hit):
            log.info("IPS dropped a flow: sid \(hit.sid, privacy: .public), \(connection.endpoint.transport.rawValue, privacy: .public) port \(connection.servicePort, privacy: .public)")
            forgetDropped(flow, hadData: true)
            return .drop()
        case .dropMismatch:
            log.info("Protocol mismatch ended a flow: \(connection.endpoint.transport.rawValue, privacy: .public) port \(connection.servicePort, privacy: .public)")
            forgetDropped(flow, hadData: true)
            return .drop()
        case .dropPattern:
            log.info("Byte pattern of an own application ended a flow: \(connection.endpoint.transport.rawValue, privacy: .public) port \(connection.servicePort, privacy: .public)")
            forgetDropped(flow, hadData: true)
            return .drop()
        case .dropWeakTls:
            log.info("Weak negotiated TLS ended a flow: \(connection.endpoint.transport.rawValue, privacy: .public) port \(connection.servicePort, privacy: .public)")
            forgetDropped(flow, hadData: true)
            return .drop()
        case .pass:
            if readsStream, let verdict = judgeServerName(flow, offset: offset, bytes: bytes) { return verdict }
            if connection.endpoint.transport == .tcp { return passCounting(flow, offset: offset, count: bytes.count, outbound: outbound) }
            if outbound, let verdict = judgeServerName(flow, offset: offset, bytes: bytes) { return verdict }
            let rest = rest(of: flow)
            if rest != .allow { return restVerdict(rest, flow, count: bytes.count) }
            return finished ? leave(flow) : NEFilterDataVerdict(passBytes: Int.max, peekBytes: 0)
        }
    }

    private func patterns(for connection: Connection, of flow: NEFilterFlow) -> [BytePatternObject] {
        lock.withLock { engine }.bytePatterns(for: Self.request(again: flow, connection))
    }

    private func endpoints(of flow: NEFilterFlow, _ connection: Connection) -> FlowInspection.Endpoints {
        let socket = flow as? NEFilterSocketFlow
        let local = socket.flatMap(Self.localAddress(of:)) ?? ""
        let localPort = socket.flatMap(Self.localPort(of:)) ?? 0
        return FlowInspection.Endpoints(localIP: local, localPort: localPort, remoteIP: connection.endpoint.ip,
                                        remotePort: connection.endpoint.port, datagram: socket?.socketProtocol == IPPROTO_UDP,
                                        servicePort: connection.servicePort, incoming: connection.direction == .incoming)
    }

    private var isFiltering: Bool {
        lock.withLock { isSwitchedOn && engine.configuration.filterEnabled }
    }

    private var isSwitchedOn: Bool { enabled || managed.inForce?.enforces == true }

    private func decideDeferred(_ flow: NEFilterFlow, offset: Int, bytes: Data, outbound: Bool) -> NEFilterDataVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow else {
            forgetDropped(flow, hadData: true)
            return .drop()
        }
        let known = Self.remote(of: socketFlow)
        if known == nil { log.info("data arrived and the flow has no remote address; judging it as one to an unknown address") }
        let remote = known ?? (Endpoint.unknownAddress, Self.remotePort(of: socketFlow))
        var judgements = 0
        while true {
            guard mayJudge(&judgements) else {
                forgetDropped(flow, hadData: true)
                return .drop()
            }
            switch decide(socketFlow, remote: remote) {
            case .allow(let connection):
                let opening = track(socketFlow, connection)
                if opening == .stale { continue }
                return readFirstData(socketFlow, connection, offset: offset, bytes: bytes, outbound: outbound)
            case .deny(let connection):
                forgetDropped(flow, hadData: true)
                reportBlocked(connection)
                return .drop()
            case .ask(let connection, let alert, let seen, let suspect):
                if connection.endpoint.host == nil, connection.endpoint.isAddressUnknown {
                    log.info("data arrived and the flow still has no address or name (\(connection.endpoint.transport.rawValue, privacy: .public))")
                    if let verdict = Verdict.unnamedServer(asked: connection.verdict) {
                        var refused = connection
                        refused.verdict = verdict
                        forgetDropped(flow, hadData: true)
                        reportBlocked(refused)
                        return .drop()
                    }
                }
                let unanswered: Verdict
                switch hold(socketFlow, connection, alert, pausedOnData: true, seen: seen, suspect: suspect, firstData: (offset, bytes, outbound)) {
                case .held: return watched(.pause(), alert.id)
                case .stale: continue
                case .full(let verdict): unanswered = verdict
                }
                var answered = connection
                answered.verdict = unanswered
                guard unanswered.action != .deny else {
                    forgetDropped(flow, hadData: true)
                    reportBlocked(answered)
                    return .drop()
                }
                let opening = track(socketFlow, answered)
                if opening == .stale { continue }
                return readFirstData(socketFlow, answered, offset: offset, bytes: bytes, outbound: outbound)
            }
        }
    }

    private func enforceRoute(_ judged: RoutingTable.Judgement, flow: NEFilterSocketFlow, heldAlert: UUID?) -> Verdict {
        let verdict = judged.verdict
        guard verdict.action == .allow || verdict.action == .ask else { return verdict }
        if let rule = judged.vpnRule {
            let id = flow.identifier
            let admitted = lock.withLock { () -> Bool in
                if let heldAlert, openFlows.waiting(heldAlert) == nil { return true }
                return openFlows.admit(id, clock: AdmissionClock.now)
            }
            if admitted { return verdict }
            log.error("blocked a connection of \(judged.request.app.name, privacy: .public) the routing proxy cannot take through its VPN")
            return Verdict(action: .deny, source: .rule(rule), reason: "Blocked: its route through a VPN could not be used")
        }
        guard judged.isGuarded else { return verdict }
        return Verdict(action: .deny, source: judged.guardRule.map { .rule($0) } ?? verdict.source,
                       reason: "Blocked: its route is unavailable because routing is not running")
    }

    private func routedVerdict(_ seen: SeenRequest, flow: NEFilterSocketFlow, in engine: RuleEngine, now: Date,
                               heldAlert: UUID? = nil) -> (RoutingTable.Judgement, Verdict) {
        let proxyActive = TransparentProxyProvider.isRunning
        let vpn = engine.hasVPNRouteRules && proxyActive ? TransparentProxyProvider.vpnRouting() : nil
        var hosts = [seen.endpoint.host]
        if case .some(let other) = seen.evidence { hosts.append(other) }
        var request = ConnectionRequest(app: seen.app, endpoint: seen.endpoint, direction: seen.direction, interface: seen.interface)
        request.aliases = seen.direction == .outgoing ? aliases(of: hosts, scope: seen.app.id, at: now) : [:]
        request.isRelayed = seen.isRelayed
        let judged = RoutingTable.judge(request, alternativeHost: seen.evidence, socketProtocol: flow.socketProtocol, in: engine, vpn: vpn,
                                        proxyActive: proxyActive, isStarterDoubted: seen.isStarterDoubted, now: now)
        return (judged, enforceRoute(judged, flow: flow, heldAlert: heldAlert))
    }

    private func decide(_ flow: NEFilterSocketFlow, remote: (ip: String, port: UInt16)) -> Decision {
        let currentEngine = lock.withLock { () -> RuleEngine in
            openFlows.judge(flow.identifier)
            return engine
        }
        let now = Date()
        var app = identity(of: flow)
        app.userID = Self.auditToken(of: flow).map { audit_token_to_ruid($0) }
        let pid = Self.pid(of: flow)
        let pidVersion = pid == nil ? nil : Self.auditToken(of: flow).map { audit_token_to_pidversion($0) }
        app.startedByPath = pid.flatMap(ResponsibleProcess.executable(for:))
        app.script = Self.auditToken(of: flow).flatMap { InterpreterScript.shared.script(of: $0, executable: app.path) }
        if currentEngine.needsResponsibleApp, let pid { app.responsible = resolver.responsibleApp(for: pid) }
        let book = ProcessLink.shared.book
        let readsPrograms = currentEngine.needsAncestors || book.isFollowing
        let line = pid.flatMap { readsPrograms || book.hasSuspects ? resolver.line(of: $0, book: book, readsPrograms: readsPrograms) : nil }
        if let programs = line?.programs, !programs.isEmpty { app.ancestors = programs }
        let isStarterDoubted = (app.responsible != nil || app.ancestors != nil) && Self.auditToken(of: flow).map { !AppIdentityResolver.isCurrent($0) } ?? false
        var direction: TrafficDirection = flow.direction == .inbound ? .incoming : .outgoing
        if direction == .incoming, flow.socketProtocol == IPPROTO_UDP || flow.socketProtocol == IPPROTO_ICMP || flow.socketProtocol == IPPROTO_ICMPV6, let pid,
           lock.withLock({ openFlows.isReply(.init(pid: pid, ip: remote.ip, port: remote.port), at: now) }) {
            direction = .outgoing
        }
        let transport: TransportProtocol
        switch flow.socketProtocol {
        case IPPROTO_TCP: transport = .tcp
        case IPPROTO_UDP: transport = remote.port == 443 ? .quic : .udp
        case IPPROTO_ICMP, IPPROTO_ICMPV6: transport = .icmp
        default: transport = .udp
        }
        let claimed = DNSLookupFlow.judgedName(
            (flow.remoteHostname ?? Self.remoteName(of: flow)).flatMap { $0.isEmpty || IPAddress($0) != nil ? nil : $0 },
            isLookup: DNSLookupFlow.isLookup(udp: flow.socketProtocol == IPPROTO_UDP, port: remote.port, direction: direction),
            proxyAnswers: { DNSProxyProvider.isRunning && IPCServer.shared.dns.answersLocally($0) })
        let attribution = direction == .outgoing
            ? lock.withLock { HostAttribution.resolve(claimed: claimed, address: remote.ip, names: names, scope: app.id, at: now) }
            : HostAttribution(primary: claimed)
        let onLocalSubnet = interfaces.isOnLocalSubnet(remote.ip)
        let onLink = interfaces.isOnLinkSubnet(remote.ip)
        let onBroadcast = interfaces.isSubnetBroadcast(remote.ip)
        let seenInterface = Self.localAddress(of: flow).flatMap { interfaces.interface(forLocalAddress: $0) }
            ?? interfaces.interface(routingTo: remote.ip)
            ?? NetworkInterface(name: "unknown", kind: .other)
        let localPort = Self.localPort(of: flow)
        let seen = SeenRequest(app: app, endpoint: Endpoint(host: attribution.primary, ip: remote.ip, port: remote.port, transport: transport,
                                                            onLocalSubnet: onLocalSubnet, localPort: localPort, onLink: onLink, onBroadcast: onBroadcast),
                               direction: direction, interface: seenInterface, evidence: attribution.alternative,
                               isRelayed: Self.isRelayed(flow, to: remote, direction: direction, interface: seenInterface), isStarterDoubted: isStarterDoubted)
        let (chosen, verdict) = routedVerdict(seen, flow: flow, in: currentEngine, now: now)
        let interface = chosen.request.interface
        var endpoint = seen.endpoint
        endpoint.host = chosen.request.host

        var connection = Connection(app: app, endpoint: endpoint, direction: direction, interface: interface,
                                    state: transport == .tcp ? .established : .datagram, firstSeen: now,
                                    establishedAt: transport == .tcp ? now : nil, isLive: true,
                                    pid: pid, verdict: verdict)
        switch verdict.action {
        case .allow:
            guard direction == .outgoing else { return .allow(connection) }
            let suspect = line.flatMap { book.suspicion(of: $0.processes, host: endpoint.displayHost, at: now) }
            return question(connection, suspect: suspect, pidVersion: pidVersion, in: currentEngine, seen: seen)
        case .deny, .pass:
            return .deny(connection)
        case .ask:
            guard IPCServer.shared.hasClient else {
                connection.verdict = currentEngine.withoutApp(verdict, app: app, endpoint: endpoint, direction: direction)
                return connection.verdict.action == .allow ? .allow(connection) : .deny(connection)
            }
            var alert = PendingAlert(createdAt: now, app: app, endpoint: endpoint, direction: direction,
                                     interface: interface, pid: connection.pid)
            alert.pidVersion = pidVersion
            return .ask(connection, alert, seen: seen)
        }
    }

    private func question(_ connection: Connection, suspect: SuspectProcess?, pidVersion: Int32?, in engine: RuleEngine, seen: SeenRequest) -> Decision {
        let isNew = engine.configuration.isNewServer(Self.serverNames(of: seen), of: connection.app)
        guard suspect != nil || isNew else { return .allow(connection) }
        let host = connection.endpoint.displayHost, isLoopback = Self.isLoopback(connection.endpoint.ip)
        let allowed = OpenFlows<Open, Held>.Allowed(suspect: suspect.map { ($0.id, $0.reason == .readSecret) }, isLoopback: isLoopback,
                                                    isByRule: connection.verdict.matchedRuleID != nil, onlyMonitors: engine.configuration.monitorOnly,
                                                    hasApp: IPCServer.shared.hasClient, isNewServer: isNew, host: host, server: Self.newServerKey(seen))
        let (reason, tells) = lock.withLock { openFlows.question(allowed) }
        if let suspect, suspect.reason == .readSecret, !isLoopback {
            if tells {
                IPCServer.shared.send(.suspect(SuspectConnection(suspect: suspect, connection: connection)))
            }
        }
        guard let reason else { return .allow(connection) }
        return asking(reason, connection, pidVersion: pidVersion, seen: seen, suspect: reason == .newServer ? nil : suspect?.id)
    }

    private static func serverNames(of seen: SeenRequest) -> [String] {
        var names = [seen.endpoint.displayHost]
        if case .some(let other) = seen.evidence { names.append(other ?? seen.endpoint.ip) }
        return names
    }

    private static func newServerKey(_ seen: SeenRequest) -> String { ([seen.app.path] + serverNames(of: seen)).joined(separator: "|") }

    private func noteAllowedNewServer(_ alertID: UUID) {
        lock.withLock {
            guard let asked = openFlows.waiting(alertID), asked.alert.suspicion == .newServer else { return }
            openFlows.allowServer(Self.newServerKey(asked.seen))
        }
    }

    private func asking(_ reason: SuspicionReason, _ connection: Connection, pidVersion: Int32?, seen: SeenRequest, suspect: UUID?) -> Decision {
        var asked = connection
        asked.verdict = Verdict(action: .ask, source: connection.verdict.source, reason: reason.text)
        var alert = PendingAlert(createdAt: connection.firstSeen, app: connection.app, endpoint: connection.endpoint, direction: connection.direction,
                                 interface: connection.interface, pid: connection.pid)
        alert.suspicion = reason
        alert.pidVersion = pidVersion
        return .ask(asked, alert, seen: seen, suspect: suspect)
    }

    private static func isLoopback(_ ip: String) -> Bool { IPAddress(ip)?.isLoopback == true }

    private enum Holding {
        case held
        case stale
        case full(Verdict)
    }

    private func hold(_ flow: NEFilterSocketFlow, _ connection: Connection, _ alert: PendingAlert, pausedOnData: Bool, seen: SeenRequest,
                      suspect: UUID?, firstData: (offset: Int, bytes: Data, outbound: Bool)? = nil) -> Holding {
        let now = ProcessInfo.processInfo.systemUptime
        let item = Held(flow: flow, connection: connection, alert: alert, pausedOnData: pausedOnData, seen: seen, firstData: firstData)
        return lock.withLock { () -> Holding in
            let requiresAllow = engine.requiresAllow(connection.verdict)
            let configuration = engine.configuration
            switch openFlows.hold(alert.id, of: flow.identifier, item, now: now, wait: TimeInterval(configuration.heldSeconds), requiresAllow: requiresAllow, suspect: suspect) {
            case .stale: return .stale
            case .full:
                let allow = configuration.allowUnanswered && !requiresAllow
                return .full(Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: Verdict.unansweredReason(allowed: allow)))
            case .held:
                watchHeld()
                IPCServer.shared.send(.alert(alert))
                return .held
            }
        }
    }

    private func watched<T: NEFilterVerdict>(_ pause: T, _ alertID: UUID) -> T {
        CallbackEnd.watch(pause) { [weak self] in
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in self?.callbackReturned(alertID) }
        }
    }

    private func callbackReturned(_ alertID: UUID) {
        let answer = lock.withLock { openFlows.returned(alertID)?.answer }
        guard isActive || answer?.verdict.action == .deny else { return letGo(alertID) }
        guard let answer else { return }
        finish(alertID, verdict: answer.verdict, byUser: answer.byUser)
    }

    private func letGo(_ alertID: UUID) {
        let stopped = Verdict(action: .allow, source: .filterDisabled, reason: "")
        guard let item = lock.withLock({ () -> Held? in
            let item = openFlows.end(alertID) { if $0.answer?.verdict.action != .deny { $0.answer = (stopped, false) } }
            if item != nil, item?.answer?.verdict.action != .deny { openFlows.release(alertID) }
            return item
        }) else { return }
        if let answer = item.answer, answer.verdict.action == .deny {
            var connection = item.connection
            connection.verdict = answer.verdict
            return refuse(item, connection)
        }
        resumeFlow(item.flow, with: item.pausedOnData ? Self.reporting(NEFilterDataVerdict.allow()) : Self.reporting(NEFilterNewFlowVerdict.allow()))
    }

    private func watchHeld() {
        guard heldTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(250))
        timer.setEventHandler { [weak self] in self?.endDueHeld() }
        heldTimer = timer
        timer.resume()
    }

    private func endDueHeld() {
        let now = ProcessInfo.processInfo.systemUptime
        for id in lock.withLock({ openFlows.unreturned(now: now) }) {
            log.error("nobody said that the callback of a held flow returned")
            callbackReturned(id)
        }
        let (due, current) = lock.withLock { () -> ([(alert: UUID, expiry: HeldAlerts.Expiry)], RuleEngine) in
            let due = openFlows.due(now: now, allowUnanswered: engine.configuration.allowUnanswered)
            if openFlows.sizes.held == 0 { heldTimer?.cancel(); heldTimer = nil }
            return (due, engine)
        }
        let date = Date()
        for (id, expiry) in due {
            guard let item = lock.withLock({ openFlows.waiting(id) }) else { continue }
            let (decided, allow, asked) = settle(item, allowing: expiry.allows, in: current, now: date)
            if let decided { finish(id, verdict: decided); continue }
            switch expiry {
            case .unansweredAllow, .unansweredDeny:
                finish(id, verdict: Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: Verdict.unansweredReason(allowed: allow)))
            case .noAppAllow, .noAppDeny:
                let isAboutProgram = item.alert.suspicion != nil && asked == item.connection.verdict
                finish(id, verdict: isAboutProgram && allow
                    ? Verdict(action: .allow, source: .modeDefault(current.configuration.mode), reason: Verdict.quitReason)
                    : current.withoutApp(asked, app: item.connection.app, endpoint: item.connection.endpoint, direction: item.connection.direction, wasHeld: true))
            }
        }
    }

    private func appConnected(_ connected: Bool) {
        let now = ProcessInfo.processInfo.systemUptime
        lock.withLock { openFlows.appConnected(connected, now: now) }
    }

    private func track(_ flow: NEFilterSocketFlow, _ connection: Connection) -> OpenFlows<Open, Held>.Opening {
        let (opening, early) = lock.withLock { open(flow, connection, heldFor: nil) }
        if let early {
            IPCServer.shared.send(.routed(id: connection.id, outcome: early))
        }
        return opening
    }

    private func open(_ flow: NEFilterSocketFlow, _ connection: Connection, heldFor alertID: UUID?) -> (OpenFlows<Open, Held>.Opening, RouteOutcome?) {
        let id = flow.identifier, date = Date(), clock = AdmissionClock.now
        let (opening, gone) = openFlows.open(id, Open(connection: connection, flow: flow), peer: Self.peer(of: connection), isHeld: alertID != nil,
                                             now: ProcessInfo.processInfo.systemUptime, date: date, clock: clock)
        guard opening != .stale else { return (opening, nil) }
        if let alertID { release(alertID, flow, allowed: true) }
        if opening == .open, openFlows.awaitsProxy(id) {
            watchAdmissions()
        }
        for (_, item, tell) in gone {
            guard tell else { continue }
            IPCServer.shared.send(.closed(id: item.connection.id, at: date))
        }
        IPCServer.shared.send(.opened(connection))
        if !gone.isEmpty {
            log.error("open flows at the limit: forgot the \(gone.count, privacy: .public) heard of longest ago")
        }
        let early = openFlows.takeRoute(id)
        if opening == .closed {
            IPCServer.shared.send(.closed(id: connection.id, at: date))
        }
        return (opening, opening == .open ? early : nil)
    }

    static func noteRoute(filterFlow: UUID, outcome: RouteOutcome) {
        guard let provider = active.withLockUnchecked({ $0 }) else { return }
        let id = provider.lock.withLock {
            provider.openFlows.noteRoute(filterFlow, outcome)?.connection.id
        }
        if let id {
            IPCServer.shared.send(.routed(id: id, outcome: outcome))
        }
    }

    private func reportBlocked(_ connection: Connection) {
        var blocked = connection
        blocked.state = .blocked; blocked.isLive = false; blocked.establishedAt = nil
        IPCServer.shared.send(.opened(blocked))
    }

    private static func peer(of connection: Connection) -> OpenFlows<Open, Held>.Peer? {
        guard connection.direction == .outgoing, [.udp, .quic, .icmp].contains(connection.endpoint.transport), let pid = connection.pid else { return nil }
        return .init(pid: pid, ip: connection.endpoint.ip, port: connection.endpoint.port)
    }

    private static func isDNSLookup(_ flow: NEFilterSocketFlow, _ connection: Connection) -> Bool {
        DNSLookupFlow.isLookup(udp: flow.socketProtocol == IPPROTO_UDP, port: connection.endpoint.port, direction: connection.direction)
    }

    private static func reporting(_ verdict: NEFilterNewFlowVerdict) -> NEFilterNewFlowVerdict {
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = .medium
        return verdict
    }

    private static func reporting(_ verdict: NEFilterDataVerdict) -> NEFilterDataVerdict {
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = .medium
        return verdict
    }

    private static func byUser(allow: Bool) -> Verdict {
        Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: allow ? "Allowed by you" : "Denied by you")
    }

    private func resolve(_ alertID: UUID, allow: Bool, origin: AlertDecision.Origin?) {
        let (mode, answer, suspect) = lock.withLock { () -> (OperatingMode, HeldAlerts.Answer, (UUID, String)?) in
            let answer = openFlows.answer(alertID, allow: allow, origin: origin) { $0.answer = (Self.byUser(allow: false), true) }
            let suspect = openFlows.suspect(of: alertID).flatMap { id in openFlows.waiting(alertID).map { (id, $0.connection.endpoint.displayHost) } }
            return (engine.configuration.mode, answer, suspect)
        }
        guard let origin, answer != .ignored else {
            if origin == nil { log.error("ignored an alert answer of an origin this build does not know") }
            return
        }
        var allow = answer == .allow
        if origin != .user, let item = lock.withLock({ openFlows.waiting(alertID) }) {
            let (decided, settled, ask) = settle(item, allowing: allow, in: lock.withLock { engine }, now: Date())
            if let decided { finish(alertID, verdict: decided); return }
            if allow, !settled {
                finish(alertID, verdict: Self.onlyUserMayAllow(ask))
                return
            }
            allow = settled
        }
        if allow, origin == .user { noteAllowedNewServer(alertID) }
        if allow, origin == .user, let (suspect, host) = suspect {
            ProcessLink.shared.book.acknowledge(suspect, host: host)
        }
        let verdict: Verdict
        switch origin {
        case .user:
            verdict = Self.byUser(allow: allow)
        case .alertsOff:
            verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                              reason: "No rule matched. \(allow ? "Allowed" : "Denied") because alerts are switched off")
        case .queueFull:
            verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                              reason: "No rule matched. \(allow ? "Allowed" : "Denied") because too many alerts were waiting")
        case .firstStart:
            verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                              reason: "No rule matched. \(allow ? "Allowed" : "Denied") because eNGF was being set up")
        case .watched:
            verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                              reason: "\(allow ? "Allowed" : "Denied") while eNGF watches this new application")
        }
        finish(alertID, verdict: verdict, byUser: origin == .user)
    }

    private func finish(_ alertID: UUID, verdict: Verdict, byUser: Bool = false) {
        guard let item = lock.withLock({ openFlows.end(alertID) { $0.answer = (verdict, byUser) } }) else { return }
        var connection = item.connection
        connection.verdict = verdict
        var judgements = 0
        while true {
            if connection.verdict.action != .deny, killSwitchHolds(item, in: lock.withLock { engine }, now: Date()) {
                connection.verdict = Verdict(action: .deny, source: connection.verdict.source, reason: "Blocked: its route is unavailable")
            }
            guard connection.verdict.action != .deny else { return refuse(item, connection) }
            guard let (opening, early) = lock.withLock({ openFlows.waiting(alertID) == nil ? nil : open(item.flow, connection, heldFor: alertID) }) else { return }
            guard opening == .stale else {
                if let early {
                    IPCServer.shared.send(.routed(id: connection.id, outcome: early))
                }
                return resume(item, connection)
            }
            guard mayJudge(&judgements) else {
                connection.verdict = Verdict(action: .deny, source: connection.verdict.source, reason: "Blocked: other rules came into force each time it was judged")
                return refuse(item, connection)
            }
            let current = lock.withLock { () -> RuleEngine in
                openFlows.judge(item.flow.identifier)
                return engine
            }
            let (decided, allow, ask) = settle(item, allowing: true, in: current, now: Date())
            if let decided, decided.action == .deny {
                connection.verdict = decided
            } else if decided == nil, !allow, !byUser {
                connection.verdict = Self.onlyUserMayAllow(ask)
            }
        }
    }

    private static func onlyUserMayAllow(_ ask: Verdict) -> Verdict {
        Verdict(action: .deny, source: ask.source, reason: "\(ask.reason). Blocked because only your answer may allow it")
    }

    private func release(_ alertID: UUID, _ flow: NEFilterSocketFlow, allowed: Bool) {
        openFlows.release(alertID)
        IPCServer.shared.send(.alertClosed(id: alertID))
    }

    private func refuse(_ item: Held, _ connection: Connection) {
        let isHeld = lock.withLock { () -> Bool in
            guard openFlows.waiting(item.alert.id) != nil else { return false }
            release(item.alert.id, item.flow, allowed: false)
            return true
        }
        guard isHeld else { return }
        forgetDropped(item.flow, hadData: item.pausedOnData)
        reportBlocked(connection)
        resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.drop() : NEFilterNewFlowVerdict.drop())
    }

    private func resume(_ item: Held, _ connection: Connection) {
        if item.pausedOnData {
            let verdict = item.firstData.map { readFirstData(item.flow, connection, offset: $0.offset, bytes: $0.bytes, outbound: $0.outbound) }
            resumeFlow(item.flow, with: Self.reporting(verdict ?? NEFilterDataVerdict.allow()))
        } else {
            resumeFlow(item.flow, with: letThrough(item.flow, connection))
        }
    }


    override func handle(_ report: NEFilterReport) {
        guard let flow = report.flow else { return }
        Self.measured("report", flow) { take(report, of: flow) }
    }

    private func take(_ report: NEFilterReport, of flow: NEFilterFlow) {
        let id = flow.identifier
        let now = Date()
        switch report.event {
        case .statistics, .flowClosed:
            let closing = report.event == .flowClosed
            let totalIn = UInt64(max(0, report.bytesInboundCount)), totalOut = UInt64(max(0, report.bytesOutboundCount))
            guard let added = lock.withLock({ () -> OpenFlows<Open, Held>.Report? in
                guard let added = openFlows.report(id, totalIn: totalIn, totalOut: totalOut, closing: closing, now: ProcessInfo.processInfo.systemUptime, date: now)
                else { return nil }
                let row = added.item.connection.id
                if added.isTraffic {
                    IPCServer.shared.send(.traffic(id: row, bytesSent: added.sent, bytesReceived: added.received, at: now))
                }
                if added.ends {
                    IPCServer.shared.send(.closed(id: row, at: now))
                }
                return added
            }) else { return }
            if added.received > 0 || added.sent > 0 {
                IPCServer.shared.send(.sample(app: added.item.connection.app, bytesIn: added.received, bytesOut: added.sent, at: now))
            }
        default:
            break
        }
    }


    private static func remote(of flow: NEFilterSocketFlow) -> (ip: String, port: UInt16)? {
        guard case .hostPort(let host, let port)? = flow.remoteFlowEndpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let a): text = "\(a)"
        case .ipv6(let a): text = "\(a)"
        case .name(let n, _): text = n
        @unknown default: return nil
        }
        let bare = text.split(separator: "%").first.map(String.init) ?? text
        guard let address = IPAddress(bare) else { return nil }
        return (address.description, port.rawValue)
    }

    private static func remotePort(of flow: NEFilterSocketFlow) -> UInt16 {
        guard case .hostPort(_, let port)? = flow.remoteFlowEndpoint else { return 0 }
        return port.rawValue
    }

    private static func remoteName(of flow: NEFilterSocketFlow) -> String? {
        guard case .hostPort(.name(let name, _), _)? = flow.remoteFlowEndpoint else { return nil }
        return name
    }

    private static func localPort(of flow: NEFilterSocketFlow) -> UInt16? {
        guard case .hostPort(_, let port)? = flow.localFlowEndpoint, port.rawValue != 0 else { return nil }
        return port.rawValue
    }

    private static func localAddress(of flow: NEFilterSocketFlow) -> String? {
        guard case .hostPort(let host, _)? = flow.localFlowEndpoint else { return nil }
        let text: String
        switch host {
        case .ipv4(let a): text = "\(a)"
        case .ipv6(let a): text = "\(a)"
        default: return nil
        }
        return text.split(separator: "%").first.map(String.init)
    }

    private static func auditToken(of flow: NEFilterFlow) -> audit_token_t? {
        guard let token = flow.sourceProcessAuditToken ?? flow.sourceAppAuditToken, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        return token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
    }

    private static func pid(of flow: NEFilterFlow) -> Int32? {
        guard let token = auditToken(of: flow) else { return nil }
        let pid = audit_token_to_pid(token)
        return pid > 0 ? pid : nil
    }

    private func identity(of flow: NEFilterFlow) -> AppIdentity {
        if let token = Self.auditToken(of: flow) {
            let pid = audit_token_to_pid(token)
            if pid == 0 { return .kernel }
            if pid > 0 { return resolver.identity(auditToken: token, fallbackName: "pid \(pid)") }
        }
        return AppIdentity(name: "Unknown process", path: "", signing: CodeSigning(kind: .unsigned), id: "process:unknown")
    }


    static let storageURL: URL? = try? FileManager.default
        .url(for: .applicationSupportDirectory, in: .localDomainMask, appropriateFor: nil, create: false)
        .appendingPathComponent(FilterIPC.extensionBundleID, isDirectory: true)

    private static let saving = OSAllocatedUnfairLock(initialState: true)
    static var savesState: Bool {
        get { saving.withLock { $0 } }
        set { saving.withLock { $0 = newValue } }
    }

    static var storageDirectory: URL? {
        guard savesState, let dir = storageURL else { return nil }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        return dir
    }

    private static let configurationName = "configuration.json"
    private static let previousConfigurationName = "configuration.previous.json"
    private static let switchesName = "configuration.switches.json"

    private static let vaultKey = KeychainVaultKey()

    static func deleteVaultKey() { vaultKey.delete() }

    static func reportListStorage(of configuration: FilterConfiguration) {
        if let fault = IPCServer.shared.blocklists.storageFault(in: configuration) { IPCServer.shared.report(fault) }
    }
    private static let vaultLog = Logger(subsystem: FilterIPC.extensionBundleID, category: "vault")

    private typealias Loaded = SavedConfiguration

    private static func loadConfiguration() -> (Loaded, ConfigurationFault?) {
        let (saved, fault) = SavedConfiguration.resolve(main: loadConfiguration(named: configurationName),
                                                        previous: loadConfiguration(named: previousConfigurationName),
                                                        wasSaved: isThere(switchesName) || isThere(IPCServer.digestName))
        if let fault, !saved.waitsForKey { vaultLog.error("\(fault.summary, privacy: .public)") }
        guard fault?.kind == .restoredPrevious, case .ready(let copy) = saved, let last = savedSwitches() else { return (saved, fault) }
        return (.ready(last.tightening(copy)), fault)
    }

    private static func isThere(_ name: String) -> Bool {
        guard let url = storageURL?.appendingPathComponent(name) else { return false }
        var status = stat()
        return lstat(url.path, &status) == 0 || (errno != ENOENT && errno != ENOTDIR)
    }

    private static func lastSwitches() -> FilterConfiguration { savedSwitches()?.configuration() ?? FilterConfiguration() }

    private static func savedSwitches() -> SavedSwitches? {
        storageURL.flatMap { try? Data(contentsOf: $0.appendingPathComponent(switchesName)) }.flatMap(SavedSwitches.read)
    }

    private static func keepSwitches(of configuration: FilterConfiguration) {
        guard let url = storageDirectory?.appendingPathComponent(switchesName), let data = SavedSwitches(configuration).data,
              (try? Data(contentsOf: url)).flatMap(SavedSwitches.read) != SavedSwitches(configuration) else { return }
        do { try ProtectedFile.write(data, to: url) } catch {
            vaultLog.error("The switches were not kept: \(error.reason, privacy: .public)")
            if unlink(url.path) != 0, errno != ENOENT { vaultLog.fault("The older switches could not be removed either") }
        }
    }

    private static func previousConfiguration() -> FilterConfiguration? {
        guard case .ready(let copy) = loadConfiguration(named: previousConfigurationName) else { return nil }
        return ready(copy)
    }

    private static func ready(_ saved: FilterConfiguration) -> FilterConfiguration {
        var saved = saved
        if let pause = saved.pause, !pause.isCurrent(at: Date()) { saved.pause = nil }
        return IPCServer.shared.blocklists.fill(saved)
    }

    private static func loadConfiguration(named name: String) -> Loaded {
        guard let url = storageURL?.appendingPathComponent(name), isThere(name) else { return .none }
        guard let stored = try? Data(contentsOf: url) else { return .damaged(reason: FilterProblem.fileUnreadable) }
        let key: SymmetricKey?
        if stored.starts(with: AtRestVault.marker) {
            switch vaultKey.existing() {
            case .key(let found): key = found
            case .gone: return .keyGone
            case .silent: return .keyUnavailable
            }
        } else {
            key = nil
        }
        switch AtRestVault.open(stored, with: key) {
        case .plain(let data), .decrypted(let data):
            return SavedConfiguration.read(data)
        case .unreadable:
            vaultLog.error("A saved configuration cannot be decrypted")
            return .damaged(reason: FilterProblem.fileNotDecrypted)
        }
    }

    private static func saveConfiguration(_ configuration: FilterConfiguration) -> String? {
        var slim = configuration
        for i in slim.blocklists.indices { slim.blocklists[i].entries = []; slim.blocklists[i].feedAuth = nil }
        guard savesState else { return nil }
        guard let directory = storageDirectory else { return notSaved("the folder for saved rules is not available") }
        guard let data = FilterIPC.encode(slim) else { return notSaved("the rules could not be encoded") }
        let url = directory.appendingPathComponent(configurationName)
        keepSwitches(of: configuration)
        let toWrite: Data
        var sealedWith: SymmetricKey?
        if !configuration.encryptsSavedCopy {
            try? FileManager.default.removeItem(at: directory.appendingPathComponent(programsName))
            toWrite = data
        } else if let key = vaultKey.key(), let sealed = AtRestVault.seal(data, with: key) {
            toWrite = sealed
            sealedWith = key
        } else {
            vaultLog.error("No key available; the configuration is saved without encryption")
            toWrite = data
        }
        if case .ready = loadConfiguration(named: configurationName), let current = try? Data(contentsOf: url) {
            let previous = directory.appendingPathComponent(previousConfigurationName)
            if let copy = AtRestVault.previousCopy(of: current, sealingWith: sealedWith) {
                do { try ProtectedFile.write(copy, to: previous) } catch { vaultLog.error("The previous copy was not kept: \(error.reason, privacy: .public)") }
            } else {
                try? FileManager.default.removeItem(at: previous)
            }
        }
        do {
            try ProtectedFile.write(toWrite, to: url)
            return nil
        } catch {
            return notSaved(error.reason)
        }
    }


    private static let programsName = "programs.sealed"
    private static let programsDelay = 10
    private static let savesPrograms = OSAllocatedUnfairLock(initialState: false)

    private static func restorePrograms() {
        guard let url = storageURL?.appendingPathComponent(programsName), let stored = try? Data(contentsOf: url), case .key(let key) = vaultKey.existing(),
              case .decrypted(let data) = AtRestVault.open(stored, with: key) else { return }
        AppIdentityResolver.shared.restorePrograms(data)
    }

    private func saveProgramsSoon() {
        guard Self.savesPrograms.withLock({ waits in defer { waits = true }; return !waits }) else { return }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .seconds(Self.programsDelay)) { [weak self] in
            Self.savesPrograms.withLock { $0 = false }
            self?.savePrograms()
        }
    }

    private func savePrograms() {
        guard let url = Self.storageDirectory?.appendingPathComponent(Self.programsName) else { return }
        guard lock.withLock({ pushed.encryptsSavedCopy }), case .key(let key) = Self.vaultKey.existing(), let data = AppIdentityResolver.shared.knownPrograms(),
              let sealed = AtRestVault.seal(data, with: key) else { return }
        do { try ProtectedFile.write(sealed, to: url) } catch { vaultLog.error("The known programs were not saved: \(error.reason, privacy: .public)") }
    }

    private static func notSaved(_ reason: String) -> String {
        vaultLog.fault("The configuration in force was not saved: \(reason, privacy: .public)")
        return reason
    }
}
