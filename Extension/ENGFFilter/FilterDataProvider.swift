import CryptoKit
import Foundation
@preconcurrency import NetworkExtension
import Network
import ENGFCore
import os
import Security

private final class InspectionSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var state: FlowInspection?

    func withLock<T>(_ body: (inout FlowInspection?) -> T) -> T { lock.withLock { body(&state) } }
}

final class FilterDataProvider: NEFilterDataProvider, @unchecked Sendable {
    private let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "filter")
    private let resolver = AppIdentityResolver()
    private let interfaces = InterfaceResolver()
    private let lock = NSLock()
    private var engine = RuleEngine(FilterConfiguration())
    private var enabled = true
    private var managed = ManagedState()
    private var managedStamp: ManagedPreferences.Stamp?
    private var builtAtStart = false
    private var pushed = FilterConfiguration()
    private var vpnTrust = VPNTrust()
    private var activeKinds: Set<NetworkInterface.Kind>?
    private var pathKey: String?
    private var pathChangedAt: Date?
    private var networkFingerprint: String?
    private let applying = NSLock()
    private var receivedFromApp = false
    private let pathMonitor = NWPathMonitor()
    private let pathQueue = DispatchQueue(label: "io.github.usenetj23.engf.filter.path")

    private struct Held {
        var flow: NEFilterSocketFlow
        var connection: Connection
        var alert: PendingAlert
        var pausedOnData: Bool
        var seen: SeenRequest
        var firstData: (offset: Int, bytes: Data, outbound: Bool)?
    }

    private struct SeenRequest {
        var app: AppIdentity
        var endpoint: Endpoint
        var direction: TrafficDirection
        var interface: NetworkInterface
        var evidence: String??
    }

    private struct Lookups {
        var scope: String?
        var queries: [UInt16: String] = [:]
    }

    private var held: [UUID: Held] = [:]
    private let heldAlerts = HeldAlerts(capacity: FilterLimits.heldFlows)
    private var heldTimer: DispatchSourceTimer?
    private var reportedSuspects: Set<String> = []
    private var allowedNewServers: Set<String> = []
    private var tracked: [UUID: Connection] = [:]
    private var routeNotes: [UUID: RouteOutcome] = [:]
    private static let maxRouteNotes = FilterLimits.routeNotes
    private var openFlows: [UUID: NEFilterSocketFlow] = [:]
    private var sniffing: [UUID: (connection: Connection, reads: Int, name: ServerNameReader)] = [:]
    private static let maxSniffReads = 4
    private var inspecting: [UUID: (connection: Connection, readsName: Bool, slot: InspectionSlot)] = [:]
    private var lingering: Set<UUID> = []
    private var dropping: Set<UUID> = []
    private var inspection = InspectionEngine()
    private static let maxInspected = FilterLimits.inspectedFlows
    private static let firstSniffBytes = 5
    private let ledger = FlowLedger(closedLimit: FilterLimits.closedFlows)
    private var recentlyClosed: [UUID: Connection] = [:]
    private var lastClosedPrune: TimeInterval = -.infinity
    private var undecided: Set<UUID> = []
    private var vpnAdmissions = VPNAdmissions()
    private var admissionTimer: DispatchSourceTimer?
    private var lookups: [UUID: Lookups] = [:]
    private let flowTable = FlowTable(capacity: FilterLimits.trackedFlows)
    private var flowCountLoggedAt: TimeInterval = 0
    private static let flowCountLogSeconds: TimeInterval = 60
    private var names = HostNameCache()
    private static let active = OSAllocatedUnfairLock<FilterDataProvider?>(uncheckedState: nil)
    private var udpPeers = RecentUDPPeers()
    private var scheduleTimer: DispatchSourceTimer?
    private var schedulesCheckedAt = Date()
    private static let scheduleCheckSeconds = 5

    private static let maxQueriesPerFlow = FilterLimits.queriesPerFlow
    private static let systemResolverPath = "/usr/sbin/mDNSResponder"

    private static let countryLookup: @Sendable (String) -> String? = { IPCServer.shared.countries.countryCode(ip: $0) }

    static func noteSystemLookup(reply: Data) {
        guard let answer = DNSMessage.answers(in: reply), let provider = active.withLockUnchecked({ $0 }) else { return }
        provider.lock.withLock { provider.names.record(name: answer.name, addresses: answer.addresses, at: Date(), scope: nil) }
    }

    static func routingEngine() -> RuleEngine? {
        guard let provider = active.withLockUnchecked({ $0 }) else { return nil }
        return provider.lock.withLock { provider.isSwitchedOn ? provider.engine : nil }
    }

    static func takeVPNAdmission(_ id: UUID) -> Bool {
        guard let provider = active.withLockUnchecked({ $0 }) else { return false }
        return provider.lock.withLock { provider.vpnAdmissions.take(id) }
    }

    static func declineUnlessAdmitted(_ id: UUID) -> Bool {
        guard let provider = active.withLockUnchecked({ $0 }) else { return false }
        return provider.lock.withLock {
            if provider.vpnAdmissions.take(id) { return true }
            provider.vpnAdmissions.noteDeclined(id, at: Date())
            return false
        }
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
        let late = lock.withLock { () -> [(UUID, NEFilterSocketFlow)] in
            let overdue = vpnAdmissions.overdue(at: Date())
            dropping.formUnion(overdue.filter { openFlows[$0] != nil })
            if vpnAdmissions.isEmpty { admissionTimer?.cancel(); admissionTimer = nil }
            return overdue.compactMap { id in openFlows[id].map { (id, $0) } }
        }
        var count = 0
        for (id, flow) in late {
            guard !TransparentProxyProvider.relays(filterFlow: id) else { _ = lock.withLock { dropping.remove(id) }; continue }
            update(flow, using: .drop(), for: .any)
            noteCut(id)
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
        loadManaged()
        Self.defineUnlockRight(log: log)
        let (loaded, fault) = Self.loadConfiguration()
        if let fault { IPCServer.shared.report(fault) }
        IPCServer.shared.noteInForce(digest: fault == nil ? nil : "")
        switch loaded {
        case .ready(var saved):
            if let pause = saved.pause, !pause.isCurrent(at: Date()) { saved.pause = nil }
            let filled = IPCServer.shared.blocklists.fill(saved)
            Self.reportListStorage(of: filled)
            let network = NetworkFingerprint.current()
            let inspectionInForce = lock.withLock { networkFingerprint = network; return inspection.settings }
            if case .success(let prepared) = ConfigurationGate.prepare(filled, trustingVPN: false, activeKinds: nil, trustingExit: false,
                                                                       trustingProfile: ConfigurationGate.trustsProfile(filled, currentNetwork: network),
                                                                       managed: lock.withLock { managed.inForce }, replacing: nil,
                                                                       inspectionInForce: inspectionInForce, countryLookup: Self.countryLookup, validating: false) {
                lock.withLock {
                    pushed = filled
                    engine = prepared.engine
                    builtAtStart = true
                    if let inspector = prepared.inspection {
                        inspection = inspector
                        IPCServer.shared.evidenceRing.setEnabled(inspector.identifies && inspector.settings.keepsEvidence)
                    }
                }
            } else {
                vaultLog.error("The saved configuration did not build; waiting for the app to send rules")
                IPCServer.shared.noteInForce(digest: "")
            }
        case .keyUnavailable:
            vaultLog.error("The key for the saved configuration cannot be read; trying again shortly")
            IPCServer.shared.noteInForce(digest: "")
            retrySavedConfiguration(attempt: 1)
        case .none, .damaged:
            break
        }
        if !lock.withLock({ builtAtStart }) { enforceManagedAlone() }
        Self.active.withLockUnchecked { $0 = self }
        let server = IPCServer.shared
        server.control.attach(onConfiguration: { [weak self] config, digest in self?.apply(config, digest: digest) },
                              onEnabled: { [weak self] on in
                                  self?.lock.withLock { self?.enabled = on }
                                  TransparentProxyProvider.rulesChanged()
                              })
        server.onResolve = { [weak self] id, allow, origin in self?.resolve(id, allow: allow, origin: origin) }
        server.onClientChange = { [weak self] connected in self?.appConnected(connected) }
        server.isEnabled = { [weak self] in self?.lock.withLock { self?.isSwitchedOn ?? true } ?? true }
        server.waitingAlerts = { [weak self] in
            guard let self else { return [] }
            return self.lock.withLock { self.held.values.map(\.alert) }.sorted { $0.createdAt < $1.createdAt }
        }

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
        let pending = lock.withLock { () -> [Held] in
            heldTimer?.cancel(); heldTimer = nil
            for id in held.keys { heldAlerts.release(id) }
            let all = Array(held.values); held.removeAll(); return all
        }
        for item in pending {
            resumeFlow(item.flow, with: item.pausedOnData ? Self.reporting(NEFilterDataVerdict.allow()) : Self.reporting(NEFilterNewFlowVerdict.allow()))
        }
        IPCServer.shared.releaseTraffic()
        completionHandler()
    }

    private func watchVPN() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let carries = VPNState.carriesTraffic(path)
            let kinds = ActiveInterfaces.kinds(of: path)
            let key = ExitRefreshPlanner.networkKey(of: path)
            if self.lock.withLock({
                defer { self.pathKey = key }
                guard let old = self.pathKey, old != key else { return false }
                self.pathChangedAt = Date()
                return true
            }) { self.reapply { !$0.exitCountries.isEmpty || $0.unknownNetworkProfile != nil } }
            if self.lock.withLock({ let changed = self.activeKinds != kinds; self.activeKinds = kinds; return changed }) {
                self.activityChanged()
            }
            if self.lock.withLock({ self.vpnTrust.observe(carries, at: Date()) }) { self.vpnTrustChanged() }
            guard carries else { return }
            self.pathQueue.asyncAfter(deadline: .now() + VPNTrust.delay) { [weak self] in
                guard let self, self.lock.withLock({ self.vpnTrust.settle(at: Date()) }) else { return }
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
        switch rebuild(from: step.configuration, save: true, remember: .app, digest: digest) {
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
        guard let step = RevertGuard.expire(lock.withLock { pushed }, now: Date()) else { return }
        let rebuilt = rebuild(from: step.configuration, save: true, remember: .reverted)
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
        guard let deadline = lock.withLock({ pushed.revertWindow?.deadline }) else { return }
        let wait = max(0, deadline.timeIntervalSinceNow)
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + wait) { [weak self] in self?.checkRevert() }
    }

    private func reapply(whenNeeded needed: (FilterConfiguration) -> Bool) {
        applying.lock()
        defer { applying.unlock() }
        let configuration = lock.withLock { pushed }
        guard needed(configuration) else { return }
        rebuild(from: configuration, save: false, remember: .nothing)
    }

    private func restore(_ saved: FilterConfiguration, matchesSavedDigest: Bool) {
        applying.lock()
        defer { applying.unlock() }
        guard !lock.withLock({ receivedFromApp }) else { return }
        var saved = saved
        if let pause = saved.pause, !pause.isCurrent(at: Date()) { saved.pause = nil }
        let filled = IPCServer.shared.blocklists.fill(saved)
        Self.reportListStorage(of: filled)
        if rebuild(from: filled, save: false, remember: .saved) != .refused { IPCServer.shared.noteInForce(digest: matchesSavedDigest ? nil : "") }
        scheduleRevertCheck()
    }

    private static let keyRetries = 5
    private static let keyRetrySeconds = 2

    private func retrySavedConfiguration(attempt: Int) {
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .seconds(Self.keyRetrySeconds)) { [weak self] in
            guard let self, Self.active.withLockUnchecked({ $0 }) === self else { return }
            let (loaded, fault) = Self.loadConfiguration()
            if let fault { IPCServer.shared.report(fault) }
            switch loaded {
            case .ready(let saved):
                self.vaultLog.info("The saved configuration was read on attempt \(attempt, privacy: .public)")
                self.restore(saved, matchesSavedDigest: fault == nil)
            case .keyUnavailable where attempt < Self.keyRetries:
                self.retrySavedConfiguration(attempt: attempt + 1)
            case .keyUnavailable:
                self.vaultLog.error("The key for the saved configuration stayed unavailable; waiting for the app to send rules")
            case .none, .damaged:
                break
            }
        }
    }

    private var vaultLog: Logger { Self.vaultLog }

    private var isActive: Bool { Self.active.withLockUnchecked { $0 } === self }

    private enum Remember { case nothing, saved, app, reverted, accepted }

    private enum Rebuilt: Equatable { case refused, applied, notSaved(String) }

    @discardableResult
    private func rebuild(from configuration: FilterConfiguration, save: Bool, remember: Remember, digest: String = "") -> Rebuilt {
        let network = NetworkFingerprint.current()
        let profileTrusted = ConfigurationGate.trustsProfile(configuration, currentNetwork: network)
        let (previous, trusted, kinds, inspectionSettings, exitTrusted, managedInForce) = lock.withLock {
            (engine, vpnTrust.isTrusted, activeKinds, inspection.settings,
                    remember != .saved && ConfigurationGate.trustsExit(configuration, fromApp: remember == .app || receivedFromApp, networkChangedAt: pathChangedAt),
                    managed.inForce)
        }
        let prepared: ConfigurationGate.Prepared
        switch ConfigurationGate.prepare(configuration, trustingVPN: trusted, activeKinds: kinds, trustingExit: exitTrusted, trustingProfile: profileTrusted,
                                         managed: managedInForce, replacing: previous,
                                         inspectionInForce: inspectionSettings, countryLookup: Self.countryLookup,
                                         validating: ![.saved, .reverted, .accepted].contains(remember), digest: digest) {
        case .success(let built): prepared = built
        case .failure(let fault):
            IPCServer.shared.report(fault)
            return .refused
        }
        let compiled = prepared.engine
        let inspector = prepared.inspection
        lock.withLock {
            engine = compiled
            networkFingerprint = network
            if let inspector {
                inspection = inspector
                IPCServer.shared.evidenceRing.setEnabled(inspector.identifies && inspector.settings.keepsEvidence)
            }
            switch remember {
            case .nothing, .accepted: break
            case .saved, .reverted: pushed = configuration
            case .app: pushed = configuration; receivedFromApp = true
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
        let notSaved = save && isActive ? Self.saveConfiguration(configuration) : nil
        decideHeld(in: compiled, now: Date())
        return notSaved.map(Rebuilt.notSaved) ?? .applied
    }

    private func decideHeld(in engine: RuleEngine, now: Date) {
        let waiting = lock.withLock { held }
        for (id, item) in waiting {
            let verdict = reconsider(item, in: engine, now: now)
            if verdict.action != .ask { finish(id, verdict: verdict) }
        }
    }

    private func reconsider(_ item: Held, in engine: RuleEngine, now: Date) -> Verdict {
        let id = item.flow.identifier
        let (chosen, verdict) = routedVerdict(item.seen, flow: item.flow, in: engine, now: now, heldAlert: item.alert.id)
        if chosen.vpnRule == nil { lock.withLock { if held[item.alert.id] != nil { vpnAdmissions.forget(id) } } }
        if item.alert.suspicion != nil, verdict.action == .allow { return item.connection.verdict }
        guard verdict.action == .allow, chosen.vpnRule == nil, killSwitchHolds(item, in: engine, now: now) else { return verdict }
        return Verdict(action: .deny, source: verdict.source, reason: "Blocked: its route is unavailable")
    }

    private func killSwitchHolds(_ item: Held, in engine: RuleEngine, now: Date) -> Bool {
        let id = item.flow.identifier
        guard engine.hasKillSwitchRoutes, TransparentProxyProvider.isRunning, !TransparentProxyProvider.relays(filterFlow: id),
              !lock.withLock({ vpnAdmissions.isAdmitted(id) }) else { return false }
        let vpn = TransparentProxyProvider.vpnRouting()
        var requests = [ConnectionRequest(app: item.seen.app, endpoint: item.seen.endpoint, direction: item.seen.direction, interface: item.seen.interface)]
        if case .some(let other) = item.seen.evidence {
            var endpoint = item.seen.endpoint
            endpoint.host = other
            requests.append(ConnectionRequest(app: item.seen.app, endpoint: endpoint, direction: item.seen.direction, interface: item.seen.interface))
        }
        return requests.contains { RoutingTable.shouldEndUnrelayed($0, in: engine, now: now, vpn: vpn) }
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
        lock.withLock { scheduleTimer?.cancel(); scheduleTimer = timer; schedulesCheckedAt = Date() }
        timer.resume()
    }


    private func loadManaged() {
        let stamp = ManagedPreferences.stamp(domain: FilterIPC.appBundleID)
        let reading = ManagedPreferences.read(domain: FilterIPC.appBundleID)
        var state = ManagedState(payload: Self.loadManagedCopy())
        state.take(reading, at: Date())
        lock.withLock { (managed, managedStamp) = (state, stamp) }
        if !state.awaitsRelease { Self.saveManagedCopy(state.payload) }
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
        guard lock.withLock({ stamp != managedStamp || managed.awaitsRelease }) else { return }
        let reading = ManagedPreferences.read(domain: FilterIPC.appBundleID)
        applying.lock()
        defer { applying.unlock() }
        let previous = lock.withLock { managed }
        var state = previous
        let changed = state.take(reading, at: Date())
        lock.withLock { managed = state }
        if changed {
            guard rebuild(from: lock.withLock { pushed }, save: false, remember: .accepted) != .refused else {
                lock.withLock { managed = previous }
                return
            }
            Self.saveManagedCopy(state.payload)
        }
        lock.withLock { managedStamp = stamp }
        noteManaged(state, reading: reading)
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
        let now = Date()
        let (current, since) = lock.withLock { () -> (RuleEngine, Date) in
            let since = schedulesCheckedAt
            schedulesCheckedAt = now
            return (engine, since)
        }
        let schedulesMoved = current.openSchedules(at: since) != current.openSchedules(at: now)
        let timedRuleEnded = current.configuration.rules.contains { rule in
            guard rule.isEnabled, case .until(let end) = rule.lifetime else { return false }
            return end > since && end <= now
        }
        if schedulesMoved || timedRuleEnded { decideHeld(in: current, now: now) }
        guard schedulesMoved || RoutingTable.ruleExpired(in: current, since: since, now: now) else { return }
        TransparentProxyProvider.rulesChanged()
        cutUnroutedFlows(current, now: now)
        guard schedulesMoved else { return }
        cutOpenFlows { OpenFlowCut.applies(to: $0, engine: current, since: since, now: now) }
    }

    private func cutUnroutedFlows(_ current: RuleEngine, now: Date = Date()) {
        guard current.hasRelayRules, TransparentProxyProvider.isRunning else { return }
        let open = lock.withLock { openFlows.compactMap { id, flow in tracked[id].map { (id, flow, $0) } } }
        let ownPID = getpid()
        var count = 0
        let vpn = TransparentProxyProvider.vpnRouting()
        for (id, flow, c) in open where c.direction == .outgoing {
            if Self.processID(of: flow) == ownPID || TransparentProxyProvider.relays(filterFlow: id) { continue }
            let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
            guard RoutingTable.shouldEndUnrelayed(request, in: current, now: now, vpn: vpn) else { continue }
            update(flow, using: .drop(), for: .any)
            noteCut(id)
            count += 1
        }
        if count > 0 { log.info("asked to end \(count) open connections that a kill switch now routes") }
    }

    private static func processID(of flow: NEFilterFlow) -> pid_t? {
        guard let token = flow.sourceProcessAuditToken, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        return audit_token_to_pid(token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) })
    }

    private func cutOpenFlows(where applies: (ConnectionRequest) -> Bool) {
        let open = lock.withLock { openFlows.compactMap { id, flow in tracked[id].map { (id, flow, $0) } } }
        var count = 0
        for (id, flow, c) in open {
            guard applies(ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)) else { continue }
            update(flow, using: .drop(), for: .any)
            noteCut(id)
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
        switch decide(socketFlow, remote: remote) {
        case .allow(let connection):
            track(flow, connection)
            guard Self.isDNSLookup(socketFlow, connection) else { return letThrough(flow, connection) }
            startInspectingLookups(of: flow, by: connection.app)
            return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: Int.max,
                                                     filterOutbound: true, peekOutboundBytes: Int.max))
        case .deny(let connection):
            reportBlocked(connection)
            return .drop()
        case .ask(let connection, let alert, let seen, let suspect):
            if connection.endpoint.host == nil, connection.endpoint.isAddressUnknown {
                log.info("no address or name yet, waiting for data before asking (\(connection.endpoint.transport.rawValue, privacy: .public))")
                return waitForData(flow)
            }
            guard let unanswered = hold(socketFlow, connection, alert, pausedOnData: false, seen: seen, suspect: suspect) else { return .pause() }
            var answered = connection
            answered.verdict = unanswered
            guard unanswered.action != .deny else {
                reportBlocked(answered)
                return .drop()
            }
            track(socketFlow, answered)
            return letThrough(socketFlow, answered)
        }
    }

    private func waitForData(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        lock.withLock { _ = undecided.insert(flow.identifier) }
        return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: 1,
                                                 filterOutbound: true, peekOutboundBytes: 1))
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        Self.measured("outbound", flow) { Self.reporting(outboundVerdict(flow, offset: offset, readBytes: readBytes)) }
    }

    private static let signposter = OSSignposter(subsystem: FilterIPC.extensionBundleID, category: "datapath")

    private static func measured<T>(_ name: StaticString, _ flow: NEFilterFlow, _ work: () -> T) -> T {
        guard signposter.isEnabled else { return work() }
        return signposter.withIntervalSignpost(name, id: signposter.makeSignpostID(from: flow), around: work)
    }

    private func restVerdict(_ flow: NEFilterFlow, count: Int) -> NEFilterDataVerdict {
        restVerdict(restPlan(flow), flow, count: count)
    }

    private func restPlan(_ flow: NEFilterFlow) -> DataPathPlan.Rest {
        let id = flow.identifier
        let (lookup, awaitsProxy, late) = lock.withLock { (lookups[id] != nil, vpnAdmissions.isAdmitted(id), dropping.contains(id)) }
        return DataPathPlan.rest(lookup: lookup, awaitsProxy: awaitsProxy, overdue: late && !TransparentProxyProvider.relays(filterFlow: id))
    }

    private func restVerdict(_ plan: DataPathPlan.Rest, _ flow: NEFilterFlow, count: Int) -> NEFilterDataVerdict {
        switch plan {
        case .allow: return .allow()
        case .passAndWatch: return NEFilterDataVerdict(passBytes: count, peekBytes: 1)
        case .passAndReadAll: return NEFilterDataVerdict(passBytes: count, peekBytes: Int.max)
        case .drop:
            log.error("dropped a connection let through a VPN that the routing proxy did not take")
            forgetDropped(flow)
            return .drop()
        }
    }

    private func outboundVerdict(_ flow: NEFilterFlow, offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        if isCounting(flow, outbound: true) { return passCounting(flow, offset: offset, count: readBytes.count, outbound: true) }
        if let verdict = inspect(flow, offset: offset, bytes: readBytes, outbound: true) { return verdict }
        if let verdict = judgeServerName(flow, offset: offset, bytes: readBytes) { return verdict }
        if let verdict = decideDeferred(flow, offset: offset, bytes: readBytes, outbound: true) { return verdict }
        if lock.withLock({ lookups[flow.identifier] != nil }), let query = DNSMessage.query(in: readBytes) {
            lock.withLock {
                guard var entry = lookups[flow.identifier] else { return }
                if entry.queries.count >= Self.maxQueriesPerFlow { entry.queries.removeAll() }
                entry.queries[query.id] = query.name
                lookups[flow.identifier] = entry
            }
        }
        return restVerdict(flow, count: readBytes.count)
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        Self.measured("inbound", flow) { Self.reporting(inboundVerdict(flow, offset: offset, readBytes: readBytes)) }
    }

    private func inboundVerdict(_ flow: NEFilterFlow, offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        if isCounting(flow, outbound: false) { return passCounting(flow, offset: offset, count: readBytes.count, outbound: false) }
        if let verdict = inspect(flow, offset: offset, bytes: readBytes, outbound: false) { return verdict }
        if let verdict = decideDeferred(flow, offset: offset, bytes: readBytes, outbound: false) { return verdict }
        if lock.withLock({ lookups[flow.identifier] != nil }), let answer = DNSMessage.answers(in: readBytes) {
            lock.withLock {
                guard var entry = lookups[flow.identifier], entry.queries[answer.id] == answer.name else { return }
                entry.queries[answer.id] = nil
                lookups[flow.identifier] = entry
                names.record(name: answer.name, addresses: answer.addresses, at: Date(), scope: entry.scope)
            }
        }
        return restVerdict(flow, count: readBytes.count)
    }

    private func shouldReadName(of connection: Connection) -> Bool {
        lock.withLock { engine.configuration.readServerNames } && connection.direction == .outgoing
            && connection.endpoint.transport == .tcp && connection.endpoint.port == 443 && connection.endpoint.host == nil
    }

    private func letThrough(_ flow: NEFilterFlow, _ connection: Connection) -> NEFilterNewFlowVerdict {
        let readsName = shouldReadName(of: connection)
        if beginInspecting(flow, connection, readsName: readsName) {
            let first = ProtocolIdentifier.maximumBytes
            return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: first,
                                                     filterOutbound: true, peekOutboundBytes: first))
        }
        let counts = connection.endpoint.transport == .tcp
        let awaitsProxy = lock.withLock { vpnAdmissions.isAdmitted(flow.identifier) }
        guard readsName || counts || awaitsProxy else { return Self.reporting(.allow()) }
        lock.withLock {
            if readsName { sniffing[flow.identifier] = (connection, Self.maxSniffReads, ServerNameReader()) }
            guard counts else { return }
            ledger.start(flow.identifier, now: ProcessInfo.processInfo.systemUptime, outbound: !readsName)
        }
        return Self.reporting(.filterDataVerdict(withFilterInbound: counts, peekInboundBytes: counts ? 1 : 0,
                                                 filterOutbound: true, peekOutboundBytes: readsName ? Self.firstSniffBytes : 1))
    }

    private func isCounting(_ flow: NEFilterFlow, outbound: Bool) -> Bool {
        lock.withLock { ledger.counts(flow.identifier, outbound: outbound) }
    }

    private func forgetDropped(_ flow: NEFilterFlow) {
        lock.withLock {
            tracked[flow.identifier] = nil; openFlows[flow.identifier] = nil; ledger.forget(flow.identifier); recentlyClosed[flow.identifier] = nil
            vpnAdmissions.forget(flow.identifier)
            endInspecting(flow.identifier)
            dropping.remove(flow.identifier)
            flowTable.forget(flow.identifier)
        }
    }

    private func endInspecting(_ id: UUID) {
        inspecting[id] = nil
        lingering.remove(id)
    }

    private func noteCut(_ id: UUID) {
        lock.withLock { flowTable.cut(id) }
    }

    private func forgetUnseen(_ ids: [UUID]) -> [String] {
        ids.compactMap { id in
            openFlows[id] = nil; ledger.forget(id); recentlyClosed[id] = nil; sniffing[id] = nil; endInspecting(id)
            lookups[id] = nil; undecided.remove(id); routeNotes[id] = nil; dropping.remove(id)
            vpnAdmissions.forget(id)
            return tracked.removeValue(forKey: id)?.id
        }
    }

    private func logFlows() {
        let now = ProcessInfo.processInfo.systemUptime
        guard let (tracked, open, counted, over) = lock.withLock({ () -> (Int, Int, Int, Int)? in
            guard now - flowCountLoggedAt >= Self.flowCountLogSeconds else { return nil }
            flowCountLoggedAt = now
            return (tracked.count, openFlows.count, ledger.countedFlows, flowTable.overCapacity)
        }) else { return }
        log.debug("flows: \(tracked, privacy: .public) tracked, \(open, privacy: .public) open, \(counted, privacy: .public) counted")
        if over > 0 { log.error("\(over, privacy: .public) open flows beyond the limit, none cut or quiet long enough to forget") }
    }

    static func trackedApp(filterFlow: UUID) -> AppIdentity? {
        guard let provider = active.withLockUnchecked({ $0 }) else { return nil }
        return provider.lock.withLock { provider.tracked[filterFlow]?.app }
    }

    private func passCounting(_ flow: NEFilterFlow, offset: Int, count: Int, outbound: Bool) -> NEFilterDataVerdict {
        let id = flow.identifier
        let bytes = lock.withLock { () -> Int? in
            guard tracked[id] != nil else { return nil }
            switch ledger.pass(id, offset: offset, count: count, outbound: outbound, now: ProcessInfo.processInfo.systemUptime,
                               sniffing: sniffing[id] != nil, inspecting: inspecting[id] != nil) {
            case .pass(let bytes): return bytes
            case .linger(let bytes): lingering.insert(id); return bytes
            case .letGo: return nil
            }
        }
        return bytes.map { NEFilterDataVerdict(passBytes: $0, peekBytes: 1) } ?? .allow()
    }

    private func judgeServerName(_ flow: NEFilterFlow, offset: Int, bytes: Data) -> NEFilterDataVerdict? {
        guard let entry = lock.withLock({ sniffing[flow.identifier] }) else { return nil }
        var reader = entry.name
        let result = reader.read([UInt8](bytes), at: offset)
        if case .needsBytes(let needed) = result, entry.reads > 1 {
            lock.withLock { sniffing[flow.identifier] = (entry.connection, entry.reads - 1, reader) }
            return NEFilterDataVerdict(passBytes: 0, peekBytes: needed)
        }
        lock.withLock { sniffing[flow.identifier] = nil }
        if case .name(let name) = result, let verdict = blockByName(flow, entry.connection, name: name) { return verdict }
        return passCounting(flow, offset: offset, count: bytes.count, outbound: true)
    }

    private func blockByName(_ flow: NEFilterFlow, _ unnamed: Connection, name: String) -> NEFilterDataVerdict? {
        var connection = unnamed
        let request = ConnectionRequest(app: connection.app, endpoint: connection.endpoint, direction: connection.direction,
                                        interface: connection.interface)
        guard let verdict = ServerNameSniffer.denial(of: request, named: name, engine: lock.withLock { engine }) else { return nil }
        let unnamedID = connection.id
        connection.endpoint.host = name
        connection.id = Connection.makeID(app: connection.app, endpoint: connection.endpoint, direction: connection.direction)
        connection.verdict = verdict
        forgetDropped(flow)
        IPCServer.shared.send(.closed(id: unnamedID, at: Date()))
        reportBlocked(connection)
        return .drop()
    }


    private func shouldInspect(_ flow: NEFilterFlow) -> Bool {
        guard let socket = flow as? NEFilterSocketFlow,
              socket.socketProtocol == IPPROTO_TCP || socket.socketProtocol == IPPROTO_UDP else { return false }
        return lock.withLock { inspection.identifies }
    }

    private func beginInspecting(_ flow: NEFilterFlow, _ connection: Connection, readsName: Bool) -> Bool {
        guard shouldInspect(flow) else { return false }
        return lock.withLock {
            guard inspecting.count - lingering.count < Self.maxInspected else { return false }
            inspecting[flow.identifier] = (connection, readsName, InspectionSlot())
            return true
        }
    }

    private func inspectFirstData(_ flow: NEFilterFlow, _ connection: Connection, offset: Int, bytes: Data, outbound: Bool) -> NEFilterDataVerdict {
        guard beginInspecting(flow, connection, readsName: false) else { return restVerdict(flow, count: bytes.count) }
        return inspect(flow, offset: offset, bytes: bytes, outbound: outbound) ?? restVerdict(flow, count: bytes.count)
    }

    private func inspect(_ flow: NEFilterFlow, offset: Int, bytes: Data, outbound: Bool) -> NEFilterDataVerdict? {
        guard let entry = lock.withLock({ inspecting[flow.identifier] }) else { return nil }
        let (engine, configuration, filtering) = lock.withLock { (inspection, self.engine.configuration, isSwitchedOn && self.engine.configuration.filterEnabled) }
        let mayDrop = filtering && !configuration.monitorOnly && !(configuration.pause?.isCurrent(at: Date()) ?? false)
        let connection = entry.connection
        if engine.settings.keepsEvidence {
            IPCServer.shared.evidenceRing.record(id: connection.id, host: connection.endpoint.displayHost, port: connection.servicePort,
                                                 outbound: outbound, offset: offset, bytes: [UInt8](bytes.prefix(FindingEvidence.maximumBytes)))
        }
        let limit = entry.readsName || engine.settings.readsTlsPostureInForce ? 5 + ProtocolIdentifier.maximumRecord : ProtocolIdentifier.maximumBytes
        let patternObjects = mayDrop && engine.settings.identifies ? patterns(for: connection) : []
        let (step, finished) = entry.slot.withLock { state -> (FlowInspection.Step, Bool) in
            var current = state ?? FlowInspection(endpoints(of: flow, connection), outboundLimit: limit,
                                                  exemptsUnrecognised: connection.app.signing.kind == .appleSystem,
                                                  bytePatterns: patternObjects,
                                                  exemptsPrevention: engine.settings.exemptsFromPrevention(connection.app))
            let before = current.revision
            let step = current.consume([UInt8](bytes.prefix(limit)), at: offset, outbound: outbound, engine: engine, mayDrop: mayDrop)
            state = current
            if current.revision != before {
                IPCServer.shared.send(.inspected(current.report(connectionID: connection.id, host: connection.endpoint.displayHost)))
            }
            if case .drop = step { return (step, true) }
            if case .dropMismatch = step { return (step, true) }
            if case .dropPattern = step { return (step, true) }
            if case .dropWeakTls = step { return (step, true) }
            return (step, current.isFinished)
        }
        lock.withLock {
            if finished { endInspecting(flow.identifier) }
        }
        switch step {
        case .peek(let needed):
            return NEFilterDataVerdict(passBytes: 0, peekBytes: needed)
        case .drop(let hit):
            log.info("IPS dropped a flow: sid \(hit.sid, privacy: .public), \(connection.endpoint.transport.rawValue, privacy: .public) port \(connection.servicePort, privacy: .public)")
            forgetDropped(flow)
            return .drop()
        case .dropMismatch:
            log.info("Protocol mismatch ended a flow: \(connection.endpoint.transport.rawValue, privacy: .public) port \(connection.servicePort, privacy: .public)")
            forgetDropped(flow)
            return .drop()
        case .dropPattern:
            log.info("Byte pattern of an own application ended a flow: \(connection.endpoint.transport.rawValue, privacy: .public) port \(connection.servicePort, privacy: .public)")
            forgetDropped(flow)
            return .drop()
        case .dropWeakTls:
            log.info("Weak negotiated TLS ended a flow: \(connection.endpoint.transport.rawValue, privacy: .public) port \(connection.servicePort, privacy: .public)")
            forgetDropped(flow)
            return .drop()
        case .pass:
            if outbound, entry.readsName, let name = entry.slot.withLock({ $0?.identified?.serverName }),
               let verdict = blockByName(flow, connection, name: name) {
                lock.withLock { endInspecting(flow.identifier) }
                return verdict
            }
            if connection.endpoint.transport == .tcp { return passCounting(flow, offset: offset, count: bytes.count, outbound: outbound) }
            let rest = restPlan(flow)
            if rest != .allow { return restVerdict(rest, flow, count: bytes.count) }
            return finished ? .allow() : NEFilterDataVerdict(passBytes: Int.max, peekBytes: 0)
        }
    }

    private func patterns(for connection: Connection) -> [BytePatternObject] {
        let request = ConnectionRequest(app: connection.app, endpoint: connection.endpoint, direction: connection.direction,
                                        interface: connection.interface)
        return lock.withLock { engine }.bytePatterns(for: request)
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

    private func decideDeferred(_ flow: NEFilterFlow, offset: Int, bytes: Data, outbound: Bool) -> NEFilterDataVerdict? {
        guard lock.withLock({ undecided.remove(flow.identifier) }) != nil else { return nil }
        guard let socketFlow = flow as? NEFilterSocketFlow, let remote = Self.remote(of: socketFlow) else {
            let configuration = lock.withLock { engine.configuration }
            log.error("flow has no remote address after sending data; applying the mode default")
            if configuration.lockdown { return .drop() }
            if configuration.monitorOnly { return .allow() }
            return configuration.mode == .silentAllow ? .allow() : .drop()
        }
        switch decide(socketFlow, remote: remote) {
        case .allow(let connection):
            track(flow, connection)
            guard Self.isDNSLookup(socketFlow, connection) else {
                return inspectFirstData(flow, connection, offset: offset, bytes: bytes, outbound: outbound)
            }
            startInspectingLookups(of: flow, by: connection.app)
            return nil
        case .deny(let connection):
            reportBlocked(connection)
            return .drop()
        case .ask(let connection, let alert, let seen, let suspect):
            if connection.endpoint.host == nil, connection.endpoint.isAddressUnknown {
                log.info("data arrived and the flow still has no address or name (\(connection.endpoint.transport.rawValue, privacy: .public))")
            }
            guard let unanswered = hold(socketFlow, connection, alert, pausedOnData: true, seen: seen, suspect: suspect,
                                        firstData: (offset, bytes, outbound)) else { return .pause() }
            var answered = connection
            answered.verdict = unanswered
            guard unanswered.action != .deny else {
                reportBlocked(answered)
                return .drop()
            }
            track(socketFlow, answered)
            return inspectFirstData(socketFlow, answered, offset: offset, bytes: bytes, outbound: outbound)
        }
    }

    private struct Judged {
        var endpoint: Endpoint
        var request: ConnectionRequest
        var verdict: Verdict
        var vpnRule: UUID?
    }

    private func enforceRoute(_ judged: Judged, named: [ConnectionRequest], flow: NEFilterSocketFlow, proxyActive: Bool,
                              in engine: RuleEngine, now: Date, heldAlert: UUID? = nil) -> Verdict {
        let verdict = judged.verdict
        guard verdict.action == .allow || verdict.action == .ask else { return verdict }
        if let rule = judged.vpnRule {
            let id = flow.identifier
            let admitted = lock.withLock { () -> Bool in
                if let heldAlert, held[heldAlert] == nil { return true }
                return vpnAdmissions.takeDecline(id) ? false : vpnAdmissions.admit(id, at: now)
            }
            if admitted { return verdict }
            log.error("blocked a connection of \(judged.request.app.name, privacy: .public) the routing proxy cannot take through its VPN")
            return Verdict(action: .deny, source: .rule(rule), reason: "Blocked: its route through a VPN could not be used")
        }
        guard !proxyActive, judged.request.direction == .outgoing,
              let decision = named.lazy.compactMap({ RoutingTable.unguardedKillSwitch($0, socketProtocol: flow.socketProtocol, in: engine, now: now) }).first
        else { return verdict }
        return Verdict(action: .deny, source: decision.routeRuleID.map { .rule($0) } ?? verdict.source,
                       reason: "Blocked: its route is unavailable because routing is not running")
    }

    private func routedVerdict(_ seen: SeenRequest, flow: NEFilterSocketFlow, in engine: RuleEngine, now: Date,
                               heldAlert: UUID? = nil) -> (Judged, Verdict) {
        let (app, endpoint, direction, interface, evidence) = (seen.app, seen.endpoint, seen.direction, seen.interface, seen.evidence)
        let proxyActive = TransparentProxyProvider.isRunning
        let vpn = engine.hasVPNRouteRules && proxyActive ? TransparentProxyProvider.vpnRouting() : nil
        func judge(_ host: String?) -> Judged {
            var named = endpoint
            named.host = host
            let request = ConnectionRequest(app: app, endpoint: named, direction: direction, interface: interface)
            let admission = RoutingTable.throughVPN(request, socketProtocol: flow.socketProtocol, in: engine, vpn: vpn, proxyActive: proxyActive, now: now)
            let judged = admission?.request ?? request
            return Judged(endpoint: named, request: judged, verdict: engine.evaluate(judged, now: now), vpnRule: admission?.rule.id)
        }
        let primary = judge(endpoint.host)
        var chosen = primary
        var named = [primary.request]
        if case .some(let other) = evidence {
            let alternative = judge(other)
            named.append(alternative.request)
            if alternative.verdict.action.strictness > chosen.verdict.action.strictness { chosen = alternative }
        }
        return (chosen, enforceRoute(chosen, named: named, flow: flow, proxyActive: proxyActive, in: engine, now: now, heldAlert: heldAlert))
    }

    private func decide(_ flow: NEFilterSocketFlow, remote: (ip: String, port: UInt16)) -> Decision {
        let currentEngine = lock.withLock { engine }
        let now = Date()
        var app = identity(of: flow)
        app.userID = Self.auditToken(of: flow).map { audit_token_to_ruid($0) }
        let pid = Self.pid(of: flow)
        let pidVersion = pid == nil ? nil : Self.auditToken(of: flow).map { audit_token_to_pidversion($0) }
        app.startedByPath = pid.flatMap(ResponsibleProcess.executable(for:))
        app.script = pid.flatMap { InterpreterScript.shared.script(pid: $0, executable: app.path) }
        if currentEngine.needsResponsibleApp, let pid { app.responsible = resolver.responsibleApp(for: pid) }
        let book = ProcessLink.shared.book
        let readsPrograms = currentEngine.needsAncestors || book.isFollowing
        let line = pid.flatMap { readsPrograms || book.hasSuspects ? resolver.line(of: $0, book: book, readsPrograms: readsPrograms) : nil }
        if let programs = line?.programs, !programs.isEmpty { app.ancestors = programs }
        var direction: TrafficDirection = flow.direction == .inbound ? .incoming : .outgoing
        if direction == .incoming, flow.socketProtocol == IPPROTO_UDP || flow.socketProtocol == IPPROTO_ICMP || flow.socketProtocol == IPPROTO_ICMPV6, let pid,
           lock.withLock({ udpPeers.isReply(pid: pid, from: remote.ip, port: remote.port, at: now) }) {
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
            flow.remoteHostname.flatMap { $0.isEmpty || IPAddress($0) != nil ? nil : $0 },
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
                               direction: direction, interface: seenInterface, evidence: attribution.alternative)
        let (chosen, verdict) = routedVerdict(seen, flow: flow, in: currentEngine, now: now)
        let interface = chosen.request.interface
        let endpoint = chosen.endpoint

        var connection = Connection(app: app, endpoint: endpoint, direction: direction, interface: interface,
                                    state: transport == .tcp ? .established : .datagram, firstSeen: now,
                                    establishedAt: transport == .tcp ? now : nil, isLive: true,
                                    pid: pid, verdict: verdict)
        switch verdict.action {
        case .allow:
            guard direction == .outgoing else { return .allow(connection) }
            if let line, let suspect = book.suspicion(of: line.processes, host: endpoint.displayHost, at: now) {
                let decision = question(suspect, connection, pidVersion: pidVersion, in: currentEngine, seen: seen)
                guard case .allow = decision else { return decision }
            }
            return questionNewServer(connection, pidVersion: pidVersion, in: currentEngine, seen: seen)
        case .deny, .pass:
            return .deny(connection)
        case .ask:
            guard IPCServer.shared.hasClient else {
                if currentEngine.requiresAllow(verdict) {
                    connection.verdict = Verdict(action: .deny, source: verdict.source,
                                                 reason: "\(verdict.reason). Blocked because eNGF was not running to ask")
                    return .deny(connection)
                }
                connection.verdict = Verdict(action: .allow, source: .modeDefault(currentEngine.configuration.mode),
                                             reason: "No rule matched. Allowed because eNGF was not running to ask")
                return .allow(connection)
            }
            var alert = PendingAlert(createdAt: now, app: app, endpoint: endpoint, direction: direction,
                                     interface: interface, pid: connection.pid)
            alert.pidVersion = pidVersion
            return .ask(connection, alert, seen: seen)
        }
    }

    private func question(_ suspect: SuspectProcess, _ connection: Connection, pidVersion: Int32?, in engine: RuleEngine, seen: SeenRequest) -> Decision {
        guard !Self.isLoopback(connection.endpoint.ip) else { return .allow(connection) }
        let host = connection.endpoint.displayHost
        if suspect.reason == .readSecret {
            let isNew = lock.withLock { () -> Bool in
                if reportedSuspects.count >= FilterLimits.captureAccessDedup { reportedSuspects.removeAll() }
                return reportedSuspects.insert("\(suspect.id)|\(host)").inserted
            }
            if isNew { IPCServer.shared.send(.suspect(SuspectConnection(suspect: suspect, connection: connection))) }
        }
        guard suspect.reason == .readSecret || connection.verdict.matchedRuleID != nil, !engine.configuration.monitorOnly, IPCServer.shared.hasClient else {
            return .allow(connection)
        }
        return asking(suspect.reason, connection, pidVersion: pidVersion, seen: seen, suspect: suspect.id)
    }

    private func questionNewServer(_ connection: Connection, pidVersion: Int32?, in engine: RuleEngine, seen: SeenRequest) -> Decision {
        guard engine.configuration.isNewServer(Self.serverNames(of: seen), of: connection.app), !Self.isLoopback(connection.endpoint.ip),
              IPCServer.shared.hasClient, !lock.withLock({ allowedNewServers.contains(Self.newServerKey(seen)) }) else { return .allow(connection) }
        return asking(.newServer, connection, pidVersion: pidVersion, seen: seen, suspect: nil)
    }

    private static func serverNames(of seen: SeenRequest) -> [String] {
        var names = [seen.endpoint.displayHost]
        if case .some(let other) = seen.evidence { names.append(other ?? seen.endpoint.ip) }
        return names
    }

    private static func newServerKey(_ seen: SeenRequest) -> String { ([seen.app.path] + serverNames(of: seen)).joined(separator: "|") }

    private func noteAllowedNewServer(_ alertID: UUID) {
        lock.withLock {
            guard let asked = held[alertID], asked.alert.suspicion == .newServer else { return }
            if allowedNewServers.count >= FilterLimits.captureAccessDedup { allowedNewServers.removeAll() }
            allowedNewServers.insert(Self.newServerKey(asked.seen))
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

    private func hold(_ flow: NEFilterSocketFlow, _ connection: Connection, _ alert: PendingAlert, pausedOnData: Bool, seen: SeenRequest,
                      suspect: UUID?, firstData: (offset: Int, bytes: Data, outbound: Bool)? = nil) -> Verdict? {
        let now = ProcessInfo.processInfo.systemUptime
        let unanswered = lock.withLock { () -> Verdict? in
            let requiresAllow = engine.requiresAllow(connection.verdict)
            let configuration = engine.configuration
            guard heldAlerts.hold(alert.id, now: now, wait: TimeInterval(configuration.heldSeconds), requiresAllow: requiresAllow, suspect: suspect) else {
                let allow = configuration.allowUnanswered && !requiresAllow
                return Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: Verdict.unansweredReason(allowed: allow))
            }
            held[alert.id] = Held(flow: flow, connection: connection, alert: alert, pausedOnData: pausedOnData, seen: seen, firstData: firstData)
            watchHeld()
            return nil
        }
        if unanswered == nil { IPCServer.shared.send(.alert(alert)) }
        return unanswered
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
        let (due, current) = lock.withLock { () -> ([(id: UUID, expiry: HeldAlerts.Expiry)], RuleEngine) in
            let due = heldAlerts.due(now: now, allowUnanswered: engine.configuration.allowUnanswered)
            if heldAlerts.count == 0 { heldTimer?.cancel(); heldTimer = nil }
            return (due, engine)
        }
        let date = Date()
        for (id, expiry) in due {
            guard let item = lock.withLock({ held[id] }) else { continue }
            let (decided, allow, _) = settle(item, allowing: expiry.allows, in: current, now: date)
            if let decided { finish(id, verdict: decided); continue }
            switch expiry {
            case .unansweredAllow, .unansweredDeny:
                finish(id, verdict: Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: Verdict.unansweredReason(allowed: allow)))
            case .noAppAllow, .noAppDeny:
                finish(id, verdict: Verdict(action: allow ? .allow : .deny,
                                            source: allow ? .modeDefault(current.configuration.mode) : item.connection.verdict.source,
                                            reason: "\(allow ? "Allowed" : "Blocked") because eNGF quit before the question was answered"))
            }
        }
    }

    private func appConnected(_ connected: Bool) {
        let now = ProcessInfo.processInfo.systemUptime
        lock.withLock { heldAlerts.appConnected(connected, now: now) }
    }

    private func track(_ flow: NEFilterFlow, _ connection: Connection) {
        let now = ProcessInfo.processInfo.systemUptime
        let (early, evicted) = lock.withLock { () -> (RouteOutcome?, [String]) in
            let evicted = forgetUnseen(flowTable.heard(flow.identifier, now: now))
            tracked[flow.identifier] = connection
            openFlows[flow.identifier] = flow as? NEFilterSocketFlow
            if vpnAdmissions.isAdmitted(flow.identifier) {
                vpnAdmissions.letThrough(flow.identifier, at: Date())
                watchAdmissions()
            }
            noteSent(connection, at: Date())
            return (routeNotes.removeValue(forKey: flow.identifier), evicted)
        }
        if !evicted.isEmpty {
            let at = Date()
            for id in evicted { IPCServer.shared.send(.closed(id: id, at: at)) }
            log.error("tracked flows at the limit: forgot the \(evicted.count, privacy: .public) heard of longest ago")
        }
        IPCServer.shared.send(.opened(connection))
        if let early { IPCServer.shared.send(.routed(id: connection.id, outcome: early)) }
    }

    static func noteRoute(filterFlow: UUID, outcome: RouteOutcome) {
        guard let provider = active.withLockUnchecked({ $0 }) else { return }
        let id = provider.lock.withLock { () -> String? in
            if let connection = provider.tracked[filterFlow] { return connection.id }
            if provider.routeNotes.count >= maxRouteNotes { provider.routeNotes.removeAll() }
            provider.routeNotes[filterFlow] = outcome
            return nil
        }
        if let id { IPCServer.shared.send(.routed(id: id, outcome: outcome)) }
    }

    private func reportBlocked(_ connection: Connection) {
        var blocked = connection
        blocked.state = .blocked; blocked.isLive = false; blocked.establishedAt = nil
        IPCServer.shared.send(.opened(blocked))
    }

    private func noteSent(_ connection: Connection, at now: Date) {
        guard connection.direction == .outgoing,
              connection.endpoint.transport == .udp || connection.endpoint.transport == .quic || connection.endpoint.transport == .icmp,
              let pid = connection.pid else { return }
        udpPeers.recordSent(pid: pid, ip: connection.endpoint.ip, port: connection.endpoint.port, at: now)
    }

    private func startInspectingLookups(of flow: NEFilterFlow, by app: AppIdentity) {
        let scope = Self.isSystemResolver(app) ? nil : app.id
        lock.withLock { lookups[flow.identifier] = Lookups(scope: scope) }
    }

    private static func isDNSLookup(_ flow: NEFilterSocketFlow, _ connection: Connection) -> Bool {
        DNSLookupFlow.isLookup(udp: flow.socketProtocol == IPPROTO_UDP, port: connection.endpoint.port, direction: connection.direction)
    }

    private static func isSystemResolver(_ app: AppIdentity) -> Bool {
        app.path == systemResolverPath && app.signing.kind == .appleSystem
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

    private func resolve(_ alertID: UUID, allow: Bool, origin: AlertDecision.Origin?) {
        let (mode, answer, suspect) = lock.withLock { () -> (OperatingMode, HeldAlerts.Answer, (UUID, String)?) in
            let answer = heldAlerts.answer(alertID, allow: allow, origin: origin)
            let suspect = heldAlerts.suspect(of: alertID).flatMap { id in held[alertID].map { (id, $0.connection.endpoint.displayHost) } }
            return (engine.configuration.mode, answer, suspect)
        }
        guard let origin, answer != .ignored else {
            if origin == nil { log.error("ignored an alert answer of an origin this build does not know") }
            return
        }
        var allow = answer == .allow
        if origin != .user, let item = lock.withLock({ held[alertID] }) {
            let (decided, settled, ask) = settle(item, allowing: allow, in: lock.withLock { engine }, now: Date())
            if let decided { finish(alertID, verdict: decided); return }
            if allow, !settled {
                finish(alertID, verdict: Verdict(action: .deny, source: ask.source, reason: "\(ask.reason). Blocked because only your answer may allow it"))
                return
            }
            allow = settled
        }
        if allow, origin == .user { noteAllowedNewServer(alertID) }
        if allow, origin == .user, let (suspect, host) = suspect { ProcessLink.shared.book.acknowledge(suspect, host: host) }
        let verdict: Verdict
        switch origin {
        case .user:
            verdict = Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: allow ? "Allowed by you" : "Denied by you")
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
        finish(alertID, verdict: verdict)
    }

    private func finish(_ alertID: UUID, verdict: Verdict) {
        guard let peek = lock.withLock({ held[alertID] }) else { return }
        let current = lock.withLock { engine }
        let verdict = verdict.action != .deny && killSwitchHolds(peek, in: current, now: Date())
            ? Verdict(action: .deny, source: verdict.source, reason: "Blocked: its route is unavailable") : verdict
        guard var item = lock.withLock({ () -> Held? in
            heldAlerts.release(alertID)
            return held.removeValue(forKey: alertID)
        }) else { return }
        IPCServer.shared.send(.alertClosed(id: alertID))
        item.connection.verdict = verdict
        if verdict.action == .deny {
            reportBlocked(item.connection)
            resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.drop() : NEFilterNewFlowVerdict.drop())
        } else {
            track(item.flow, item.connection)
            if item.pausedOnData {
                let verdict = item.firstData.map { inspectFirstData(item.flow, item.connection, offset: $0.offset, bytes: $0.bytes, outbound: $0.outbound) }
                resumeFlow(item.flow, with: Self.reporting(verdict ?? NEFilterDataVerdict.allow()))
            } else {
                resumeFlow(item.flow, with: letThrough(item.flow, item.connection))
            }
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
            let uptime = ProcessInfo.processInfo.systemUptime
            if closing {
                lock.withLock {
                    undecided.remove(id); lookups[id] = nil; routeNotes[id] = nil; openFlows[id] = nil; sniffing[id] = nil; endInspecting(id)
                    dropping.remove(id)
                    vpnAdmissions.forget(id)
                }
            }
            var evicted: [String] = []
            defer { for closedID in evicted { IPCServer.shared.send(.closed(id: closedID, at: now)) } }
            let totalIn = UInt64(max(0, report.bytesInboundCount)), totalOut = UInt64(max(0, report.bytesOutboundCount))
            guard let (connection, firstClose, added) = lock.withLock({ () -> (Connection, Bool, (received: UInt64, sent: UInt64))? in
                pruneClosed(now: uptime)
                let known: (Connection, Bool)?
                if let connection = tracked[id] {
                    noteSent(connection, at: now)
                    if closing { flowTable.forget(id) } else { evicted = forgetUnseen(flowTable.heard(id, now: uptime)) }
                    known = (connection, closing)
                } else if closing, let closed = recentlyClosed[id] {
                    known = (closed, false)
                } else {
                    known = nil
                }
                let added = ledger.report(id, totalIn: totalIn, totalOut: totalOut, closing: closing, counts: known != nil)
                guard let (connection, firstClose) = known else { return nil }
                if firstClose {
                    tracked[id] = nil
                    if ledger.close(id, now: uptime) { recentlyClosed.removeAll() }
                    recentlyClosed[id] = connection
                }
                return (connection, firstClose, added)
            }) else { return }
            let received = added.received, sent = added.sent
            if received > 0 || sent > 0 {
                IPCServer.shared.send(.traffic(id: connection.id, bytesSent: sent, bytesReceived: received, at: now))
                IPCServer.shared.send(.sample(app: connection.app, bytesIn: received, bytesOut: sent, at: now))
            }
            if firstClose { IPCServer.shared.send(.closed(id: connection.id, at: now)) }
        default:
            break
        }
    }

    private func pruneClosed(now: TimeInterval) {
        guard now - lastClosedPrune >= 1 else { return }
        lastClosedPrune = now
        for id in ledger.prune(now: now) { recentlyClosed[id] = nil }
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

    private static let vaultKey = KeychainVaultKey()

    static func deleteVaultKey() { vaultKey.delete() }

    static func reportListStorage(of configuration: FilterConfiguration) {
        if let fault = IPCServer.shared.blocklists.storageFault(in: configuration) { IPCServer.shared.report(fault) }
    }
    private static let vaultLog = Logger(subsystem: FilterIPC.extensionBundleID, category: "vault")

    private typealias Loaded = SavedConfiguration

    private static func loadConfiguration() -> (Loaded, ConfigurationFault?) {
        let (saved, fault) = SavedConfiguration.resolve(main: loadConfiguration(named: configurationName),
                                                        previous: loadConfiguration(named: previousConfigurationName))
        if let fault { vaultLog.error("\(fault.summary, privacy: .public)") }
        return (saved, fault)
    }

    private static func loadConfiguration(named name: String) -> Loaded {
        guard let url = storageURL?.appendingPathComponent(name), FileManager.default.fileExists(atPath: url.path) else { return .none }
        guard let stored = try? Data(contentsOf: url) else { return .damaged(reason: "the saved file cannot be read") }
        let key: SymmetricKey?
        if stored.starts(with: AtRestVault.marker) {
            guard let found = vaultKey.key() else { return .keyUnavailable }
            key = found
        } else {
            key = nil
        }
        switch AtRestVault.open(stored, with: key) {
        case .plain(let data), .decrypted(let data):
            return SavedConfiguration.read(data)
        case .unreadable:
            vaultLog.error("A saved configuration cannot be decrypted")
            return .damaged(reason: "the saved file cannot be decrypted")
        }
    }

    private static func saveConfiguration(_ configuration: FilterConfiguration) -> String? {
        var slim = configuration
        for i in slim.blocklists.indices { slim.blocklists[i].entries = []; slim.blocklists[i].feedAuth = nil }
        guard savesState else { return nil }
        guard let directory = storageDirectory else { return notSaved("the folder for saved rules is not available") }
        guard let data = FilterIPC.encode(slim) else { return notSaved("the rules could not be encoded") }
        let url = directory.appendingPathComponent(configurationName)
        let toWrite: Data
        var sealedWith: SymmetricKey?
        if !configuration.encryptsSavedCopy {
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

    private static func notSaved(_ reason: String) -> String {
        vaultLog.fault("The configuration in force was not saved: \(reason, privacy: .public)")
        return reason
    }
}
