import Foundation
@preconcurrency import NetworkExtension
import SystemExtensions
import ENGFCore
import ENGFUI
import os

final class NetworkExtensionBackend: NSObject, FilterBackend, FilterAppXPC, @unchecked Sendable {
    let id = "network-extension"
    var statusStream: AsyncStream<FilterStatus> { statusOut.stream }
    var connectionEvents: AsyncStream<ConnectionEvent> { eventsOut.stream }
    var trafficSamples: AsyncStream<TrafficSampleEvent> { samplesOut.stream }
    var pendingAlerts: AsyncStream<PendingAlert> { alertsOut.stream }

    private let statusOut = Outlet<FilterStatus>(keeping: 8)
    private let eventsOut = Outlet<ConnectionEvent>(keeping: 20_000)
    private let samplesOut = Outlet<TrafficSampleEvent>(keeping: 20_000)
    private let alertsOut = Outlet<PendingAlert>(keeping: 1_000)
    private var status: AsyncStream<FilterStatus>.Continuation { statusOut.input }
    private let log = Logger(subsystem: FilterIPC.appBundleID, category: "extension")
    private let sampleApps = OSAllocatedUnfairLock(initialState: SampleIdentities.Resolver())
    private let queue = DispatchQueue(label: "\(FilterIPC.appBundleID).extension")

    private var connection: NSXPCConnection?
    private var running = false
    private var requests: [UUID: ExtensionRequest] = [:]
    private var asking = false
    private var installed = false
    private var wantsEnabled = true
    private var heldElsewhere = false
    private var rules: FilterConfiguration?
    private var countryDatabase: URL?
    private var dnsSettings: DNSProxySettings?
    private var dnsDecision = 0
    private var reportDNS: (@Sendable (DNSProxyState) -> Void)?
    private var routingWanted: Bool?
    private var routingDecision = 0
    private var reportRouting: (@Sendable (RoutingState) -> Void)?
    private var routingSaving = false
    private var routingPending = false
    private var routingObserver: NSObjectProtocol?
    private var isRegistered = false
    private var asks = FailedAsks()
    private var watch = ConfigurationWatch()
    private var heartbeat: DispatchSourceTimer?
    private var reportHealth: (@Sendable (ExtensionHealth) -> Void)?
    private static let heartbeatInterval: TimeInterval = 30
    private var shipping = BlocklistShipping()
    private var reconnectDelay: TimeInterval = 1
    private var reconnect: DispatchWorkItem?


    func start() async {
        queue.async { [self] in
            guard !running else { return }
            running = true
            if let reason = EmbeddedFilter.cannotInstall { status.yield(.unavailable(reason: reason)) } else { install() }
        }
    }

    func reinstall() {
        queue.async { [self] in
            guard running, !asking, !heldElsewhere, EmbeddedFilter.cannotInstall == nil else { return }
            log.notice("reinstall of the filter extension requested")
            install()
        }
    }

    func stop() async {
        queue.async { [self] in
            running = false
            installed = false
            asking = false
            heldElsewhere = false
            reconnect?.cancel()
            dropConnection()
        }
    }

    private func install() {
        status.yield(.unavailable(reason: FilterProblem.installing))
        log.notice("activation requested for \(FilterIPC.extensionBundleID, privacy: .public)")
        asking = true
        let id = UUID()
        requests[id] = ExtensionRequest(installing: true, queue: queue) { [weak self] answer in self?.installAnswered(answer, to: id) }
    }

    private func installAnswered(_ answer: ExtensionRequest.Answer, to id: UUID) {
        asking = false
        if case .waitingForUser = answer {} else { requests[id] = nil }
        switch answer {
        case .waitingForUser:
            log.notice("activation needs approval in System Settings")
            status.yield(.unavailable(reason: FilterProblem.needsApproval))
        case .finished(.completed):
            log.notice("activation completed")
            installed = true
            switchAsWanted()
        case .finished(let result):
            log.notice("activation completes after a restart (result \(result.rawValue, privacy: .public))")
            status.yield(.unavailable(reason: FilterProblem.needsRestart))
        case .failed(let error):
            let failure = error as NSError
            let code = failure.domain == OSSystemExtensionErrorDomain ? "OSSystemExtensionError \(failure.code)" : "\(failure.domain) \(failure.code)"
            log.error("activation failed, \(code, privacy: .public): \(error.localizedDescription, privacy: .public)")
            status.yield(.unavailable(reason: FilterProblem.notInstalled(error)))
        }
    }


    func apply(configuration: FilterConfiguration) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let pending = OSAllocatedUnfairLock<CheckedContinuation<Void, Never>?>(initialState: continuation)
            let finish: @Sendable () -> Void = { pending.withLock { $0.take() }?.resume() }
            queue.async { [self] in
                rules = configuration
                sendRules(then: finish)
            }
            queue.asyncAfter(deadline: .now() + 2, execute: finish)
        }
    }

    private func sendRules(allLists: Bool = false, retry: Bool = true, then: @escaping @Sendable () -> Void = {}) {
        if allLists { shipping.reset() }
        guard let rules, let provider = proxy(), let update = FilterIPC.encode(shipping.update(for: rules)) else { then(); return }
        let sentAt = Date()
        watch.sent(update, at: sentAt)
        provider.apply(configuration: update) { [weak self, log] accepted in
            if accepted, allLists, let backend = self { backend.queue.async { backend.allListsSentAt = sentAt } }
            switch (accepted, retry, self) {
            case (false, true, let backend?): backend.queue.async { backend.sendRules(allLists: true, retry: false, then: then) }
            case (false, false, _): log.error("the filter extension rejected the configuration"); then()
            default: then()
            }
        }
    }


    func observeHealth(_ report: @escaping @Sendable (ExtensionHealth) -> Void) {
        queue.async {
            self.reportHealth = report
            report(self.watch.health)
        }
    }

    func resync() {
        queue.async { [self] in
            sendRules(allLists: true)
            beat()
        }
    }

    private func startHeartbeat() {
        heartbeat?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2, repeating: Self.heartbeatInterval)
        timer.setEventHandler { [weak self] in self?.beat() }
        timer.resume()
        heartbeat = timer
    }

    private func beat() {
        guard isRegistered, let provider = proxy() else { return }
        provider.configurationDigest { [weak self] digest in
            guard let backend = self else { return }
            backend.queue.async {
                guard backend.isRegistered else { return }
                if backend.watch.heard(digest: digest, at: Date()) { backend.sendRules(allLists: true) }
                backend.reportHealth?(backend.watch.health)
            }
        }
    }

    private func stopHeartbeat() {
        heartbeat?.cancel()
        heartbeat = nil
        isRegistered = false
        watch.lost()
        reportHealth?(watch.health)
    }

    func setEnabled(_ enabled: Bool) async {
        queue.async { [self] in
            wantsEnabled = enabled
            if installed { switchAsWanted() }
        }
    }

    private func switchAsWanted() {
        switch FilterSwitchPlan.plan(wantsEnabled: wantsEnabled, holdsFilter: isRegistered, heldElsewhere: heldElsewhere) {
        case .switchOn: switchFilter(on: true)
        case .switchOff: switchFilter(on: false)
        case .confirmHolder: confirmHolderBeforeOff()
        case .waitForHolder: break
        }
    }

    private func confirmHolderBeforeOff() {
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { [weak self] error in
            guard let self else { return }
            self.queue.async {
                guard self.running, !self.wantsEnabled, !self.isRegistered, self.connection == nil else { return }
                if error == nil, manager.isEnabled { self.connect() } else { self.status.yield(.off) }
            }
        }
    }

    func managedSettings() async -> Data? {
        await ask(Data.self, timeout: 3, "the managed settings") { $0.managedSettings(reply: $1) }
    }

    func neighbours() async -> [Neighbour]? {
        let table = await ask([Neighbour].self, timeout: 3, "its neighbour table") { $0.neighbours(reply: $1) }
        if let table { log.info("Neighbour table from the filter: \(table.count) entries") }
        return table
    }

    func dnsLog() async -> DNSLogSnapshot? {
        await ask(DNSLogSnapshot.self, timeout: 3, "its DNS log") { $0.dnsLog(reply: $1) }
    }

    func clearDNSLog() {
        queue.async { self.proxy()?.clearDNSLog { _ in } }
    }

    func layer2() async -> [LanFinding] {
        await ask([LanFinding].self, timeout: 50, "the link layer announcements") { $0.discoverLayer2(reply: $1) } ?? []
    }

    func evidence(ids: [String]) async -> EvidenceReply? {
        guard let request = FilterIPC.encode(EvidenceRequest(ids: ids)) else { return nil }
        return await ask(EvidenceReply.self, timeout: 3, "evidence for a flow") { $0.evidence(for: request, reply: $1) }
    }

    private func ask<Value: Decodable & Sendable>(
        _ type: Value.Type, timeout: TimeInterval, _ what: String,
        _ request: @escaping @Sendable (FilterProviderXPC, @escaping @Sendable (Data) -> Void) -> Void
    ) async -> Value? {
        await withCheckedContinuation { (continuation: CheckedContinuation<Value?, Never>) in
            queue.async { [self] in
                guard isRegistered, asks.mayAsk, let connection else { continuation.resume(returning: nil); return }
                let process = asks.process
                let pending = OSAllocatedUnfairLock<CheckedContinuation<Value?, Never>?>(initialState: continuation)
                @Sendable func finish(_ value: Value?) -> Bool {
                    let waiting = pending.withLock { current in defer { current = nil }; return current }
                    waiting?.resume(returning: value)
                    return waiting != nil
                }
                let failed: @Sendable () -> Void = { [weak self] in
                    guard finish(nil), let backend = self else { return }
                    backend.log.error("The filter did not send \(what, privacy: .public)")
                    backend.queue.async {
                        if backend.asks.ended(process: process, isAnswered: false) {
                            backend.log.error("Too many requests failed; the filter gets no more until the app starts again")
                        }
                    }
                }
                guard let provider = connection.remoteObjectProxyWithErrorHandler({ _ in failed() }) as? FilterProviderXPC
                else { _ = finish(nil); return }
                request(provider) { [weak self] data in
                    guard finish(FilterIPC.decode(Value.self, from: data)), let backend = self else { return }
                    backend.queue.async { backend.asks.ended(process: process, isAnswered: true) }
                }
                queue.asyncAfter(deadline: .now() + timeout) { failed() }
            }
        }
    }

    func resolve(alert: PendingAlert, decision: AlertDecision) async {
        let id = alert.id.uuidString, allows = decision.action == .allow, origin = decision.origin.rawValue
        queue.async { [self] in proxy()?.resolve(alertID: id, allow: allows, origin: origin) }
    }

    func setCountryDatabase(_ url: URL?) {
        queue.async {
            self.countryDatabase = url
            self.sendCountryDatabase()
        }
    }

    private func sendCountryDatabase() {
        guard let url = countryDatabase, let provider = proxy() else { return }
        provider.countryDatabaseEpoch { [weak self, log] epoch in
            guard let backend = self else { return }
            backend.queue.async {
                guard let build = try? MMDBReader(url: url).metadata.buildEpoch,
                      CountryDatabaseStore.shouldSend(appBuild: build, filterEpoch: epoch),
                      let data = try? Data(contentsOf: url), let provider = backend.proxy() else { return }
                provider.updateCountryDatabase(data) { accepted in
                    if !accepted { log.error("the filter extension rejected the country database") }
                }
            }
        }
    }


    func setDNSProxy(_ settings: DNSProxySettings?, report: @escaping @Sendable (DNSProxyState) -> Void) {
        queue.async {
            self.dnsSettings = settings
            self.reportDNS = report
            self.syncDNSProxy()
        }
    }

    private func syncDNSProxy() {
        guard isRegistered, let report = reportDNS else { return }
        dnsDecision &+= 1
        let decision = dnsDecision
        guard wantsEnabled, let data = dnsSettings?.encoded(), let provider = proxy() else {
            configureDNSProxy(enabled: false, report: report)
            return
        }
        provider.updateDNSProxy(data) { [weak self] accepted in
            guard let backend = self else { return }
            backend.queue.async {
                guard decision == backend.dnsDecision else { return }
                if accepted { backend.configureDNSProxy(enabled: true, report: report) }
                else { report(.failed(FilterProblem.settingsRejected)) }
            }
        }
    }

    private func configureDNSProxy(enabled: Bool, report: @escaping @Sendable (DNSProxyState) -> Void) {
        let manager = NEDNSProxyManager.shared()
        manager.loadFromPreferences { [log] error in
            if let error { report(.failed(error.localizedDescription)); return }
            if enabled {
                let configuration = NEDNSProxyProviderProtocol()
                configuration.providerBundleIdentifier = FilterIPC.extensionBundleID
                manager.providerProtocol = configuration
                manager.localizedDescription = "eNGF"
            } else if !manager.isEnabled {
                report(.inactive)
                return
            }
            manager.isEnabled = enabled
            manager.saveToPreferences { error in
                if let error {
                    log.error("the DNS proxy was not saved: \(error.localizedDescription, privacy: .public)")
                    report(.failed(error.localizedDescription))
                } else {
                    report(enabled ? .active : .inactive)
                }
            }
        }
    }


    func setRouting(_ wanted: Bool, report: @escaping @Sendable (RoutingState) -> Void) {
        queue.async {
            let changed = self.routingWanted != wanted
            self.routingWanted = wanted
            self.reportRouting = report
            if changed { self.syncRouting() }
        }
    }

    private func syncRouting(force: Bool = false) {
        guard let report = reportRouting, force || (isRegistered && routingWanted != nil) else { return }
        routingDecision &+= 1
        guard !routingSaving else { routingPending = true; return }
        routingSaving = true
        configureTransparentProxy(enabled: routingWanted == true && wantsEnabled, decision: routingDecision, report: report)
    }

    private func routingSaved() {
        routingSaving = false
        guard routingPending else { return }
        routingPending = false
        syncRouting(force: true)
    }

    private func configureTransparentProxy(enabled: Bool, decision: Int, report: @escaping @Sendable (RoutingState) -> Void) {
        NETransparentProxyManager.loadAllFromPreferences { [weak self, log] managers, error in
            guard let backend = self else { return }
            let saved: @Sendable () -> Void = { backend.queue.async { backend.routingSaved() } }
            if let error { report(.failed(error.localizedDescription)); saved(); return }
            let existing = managers?.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == FilterIPC.extensionBundleID }
            guard enabled || existing?.isEnabled == true else {
                backend.queue.async { backend.stopWatchingRouting() }
                report(.inactive); saved(); return
            }
            let manager = existing ?? NETransparentProxyManager()
            if enabled {
                let configuration = NETunnelProviderProtocol()
                configuration.providerBundleIdentifier = FilterIPC.extensionBundleID
                configuration.serverAddress = "eNGF"
                manager.protocolConfiguration = configuration
                manager.localizedDescription = "eNGF Routing"
                manager.onDemandRules = [NEOnDemandRuleConnect()]
            } else {
                manager.connection.stopVPNTunnel()
            }
            manager.isOnDemandEnabled = enabled
            manager.isEnabled = enabled
            manager.saveToPreferences { error in
                defer { saved() }
                if let error {
                    log.error("the transparent proxy was not saved: \(error.localizedDescription, privacy: .public)")
                    report(.failed(error.localizedDescription))
                    return
                }
                backend.queue.async {
                    guard enabled else { backend.stopWatchingRouting(); report(.inactive); return }
                    guard decision == backend.routingDecision else { return }
                    backend.startTransparentProxy(manager, report: report)
                }
            }
        }
    }

    private func startTransparentProxy(_ manager: NETransparentProxyManager, report: @escaping @Sendable (RoutingState) -> Void) {
        manager.loadFromPreferences { [weak self, log] error in
            guard let backend = self else { return }
            if let error { report(.failed(error.localizedDescription)); return }
            backend.queue.async { backend.watchRouting(manager.connection, report: report) }
            do {
                if manager.connection.status != .connected && manager.connection.status != .connecting {
                    try manager.connection.startVPNTunnel()
                }
            } catch {
                log.error("the transparent proxy did not start: \(error.localizedDescription, privacy: .public)")
                report(.failed(error.localizedDescription))
            }
        }
    }

    private func watchRouting(_ connection: NEVPNConnection, report: @escaping @Sendable (RoutingState) -> Void) {
        stopWatchingRouting()
        let decision = routingDecision
        routingObserver = NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: connection, queue: nil) { [weak self] _ in
            guard let backend = self else { return }
            backend.queue.async {
                guard decision == backend.routingDecision else { return }
                report(Self.routingState(connection.status))
            }
        }
        report(Self.routingState(connection.status))
    }

    private func stopWatchingRouting() {
        if let routingObserver { NotificationCenter.default.removeObserver(routingObserver) }
        routingObserver = nil
    }

    private static func routingState(_ status: NEVPNStatus) -> RoutingState {
        switch status {
        case .connected: .active
        case .connecting, .reasserting: .starting
        case .invalid: .failed(FilterProblem.notConfigured)
        case .disconnected, .disconnecting: .inactive
        @unknown default: .inactive
        }
    }


    private func switchFilter(on enabled: Bool) {
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { [weak self] loadError in
            guard let self else { return }
            if let loadError { return failed("The filter configuration could not be read", loadError,
                                                FilterProblem.settingUnreadable(loadError)) }
            if manager.providerConfiguration == nil {
                let sockets = NEFilterProviderConfiguration()
                (sockets.filterSockets, sockets.filterPackets) = (true, false)
                manager.providerConfiguration = sockets
                manager.localizedDescription = "eNGF"
            }
            manager.isEnabled = enabled
            manager.saveToPreferences { saveError in
                if let saveError { return self.failed("The filter was not allowed in System Settings", saveError,
                                                                FilterProblem.notAllowed(saveError)) }
                self.queue.async { enabled ? self.connect() : self.pause() }
            }
        }
    }

    private func pause() {
        if let report = reportDNS {
            dnsDecision &+= 1
            configureDNSProxy(enabled: false, report: report)
        }
        syncRouting(force: true)
        stopHeartbeat()
        dropConnection()
        status.yield(.off)
    }

    private func failed(_ step: String, _ error: Error, _ reason: String) {
        log.error("\(step, privacy: .public): \(error.localizedDescription, privacy: .public)")
        status.yield(.unavailable(reason: reason))
    }


    private func connect() {
        guard running else { return }
        guard let link = EmbeddedFilter.connection(receiver: self) else {
            status.yield(.unavailable(reason: FilterProblem.noServiceName))
            return
        }
        connection?.invalidate()
        let token = ObjectIdentifier(link)
        let lost: @Sendable () -> Void = { [weak self] in
            guard let backend = self else { return }
            backend.queue.async { backend.lost(token) }
        }
        link.invalidationHandler = lost
        link.interruptionHandler = lost
        connection = link
        sampleApps.withLock { $0.reset() }
        link.resume()
        proxy()?.register { [weak self] holdsFilter in
            guard let backend = self else { return }
            backend.queue.async { holdsFilter ? backend.registered() : backend.refused(token) }
        }
    }

    private func dropConnection() {
        connection?.invalidate()
        connection = nil
    }

    private func lost(_ token: ObjectIdentifier) {
        guard let link = connection, ObjectIdentifier(link) == token else { return }
        connection = nil
        stopHeartbeat()
        guard running else { return }
        guard wantsEnabled || heldElsewhere else {
            status.yield(.off)
            return
        }
        status.yield(.unavailable(reason: FilterProblem.lostContact))
        connectLater()
    }

    private func refused(_ token: ObjectIdentifier) {
        guard running, let link = connection, ObjectIdentifier(link) == token else { return }
        if !heldElsewhere { log.notice("eNGF of another user session holds the filter; trying again later") }
        heldElsewhere = true
        stopHeartbeat()
        dropConnection()
        status.yield(.unavailable(reason: CaptureAccessState.connectedElsewhereReason))
        connectLater()
    }

    private func connectLater() {
        let wait = reconnectDelay
        reconnectDelay = min(wait * 2, 30)
        reconnect?.cancel()
        let next = DispatchWorkItem { [weak self] in
            guard let backend = self, backend.connection == nil else { return }
            backend.connect()
        }
        reconnect = next
        queue.asyncAfter(deadline: .now() + wait, execute: next)
    }

    private var allListsSentAt: Date?

    private func predatesFullSend(_ fault: ConfigurationFault) -> Bool {
        allListsSentAt.map { fault.at < $0 } ?? false
    }

    private func registered() {
        reconnectDelay = 1
        heldElsewhere = false
        if !wantsEnabled { switchFilter(on: false); return }
        sendRules(allLists: true)
        proxy()?.setEnabled(wantsEnabled) { _ in }
        sendCountryDatabase()
        asks.registered(process: connection?.processIdentifier ?? 0)
        isRegistered = true
        syncDNSProxy()
        syncRouting()
        startHeartbeat()
        status.yield(wantsEnabled ? .active : .off)
    }

    private func proxy() -> FilterProviderXPC? {
        connection?.remoteObjectProxyWithErrorHandler { [log] error in
            log.error("XPC error: \(error.localizedDescription, privacy: .public)")
        } as? FilterProviderXPC
    }

    func deliver(events data: Data) {
        guard let batch = FilterIPC.decode([FilterIPC.Event].self, from: data) else { return }
        for event in batch {
            switch event.route {
            case .connection(let change):
                if case .configurationFault(let fault) = change {
                    queue.async { [self] in
                        watch.reported(fault)
                        reportHealth?(watch.health)
                        if fault.kind == .blocklistsMissing, !predatesFullSend(fault) { sendRules(allLists: true) }
                    }
                }
                eventsOut.input.yield(change)
            case .sample:
                if let sample = sampleApps.withLock({ $0.resolve(event) }) { samplesOut.input.yield(sample) }
            case .alert(let alert):
                alertsOut.input.yield(alert)
            }
        }
    }
}

private nonisolated struct Outlet<Element: Sendable>: Sendable {
    let stream: AsyncStream<Element>
    let input: AsyncStream<Element>.Continuation

    init(keeping newest: Int) {
        (stream, input) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(newest))
    }
}
