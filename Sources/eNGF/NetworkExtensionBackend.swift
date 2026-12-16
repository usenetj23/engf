import Foundation
@preconcurrency import NetworkExtension
import SystemExtensions
import ENGFCore
import ENGFUI
import os

final class NetworkExtensionBackend: NSObject, FilterBackend, OSSystemExtensionRequestDelegate, FilterAppXPC, @unchecked Sendable {
    let id = "network-extension"
    let statusStream: AsyncStream<FilterStatus>
    let connectionEvents: AsyncStream<ConnectionEvent>
    let trafficSamples: AsyncStream<TrafficSampleEvent>
    let pendingAlerts: AsyncStream<PendingAlert>

    private let status: AsyncStream<FilterStatus>.Continuation
    private let events: AsyncStream<ConnectionEvent>.Continuation
    private let traffic: AsyncStream<TrafficSampleEvent>.Continuation
    private let alerts: AsyncStream<PendingAlert>.Continuation
    private let log = Logger(subsystem: FilterIPC.appBundleID, category: "extension")
    private let queue = DispatchQueue(label: FilterIPC.appBundleID + ".extension")

    private var connection: NSXPCConnection?
    private var started = false
    private var activated = false
    private var wantsEnabled = true
    private var lastConfiguration: FilterConfiguration?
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
    private var askFailures = 0
    private var watch = ConfigurationWatch()
    private var heartbeat: DispatchSourceTimer?
    private var reportHealth: (@Sendable (ExtensionHealth) -> Void)?
    private static let heartbeatInterval: TimeInterval = 30
    private var shipping = BlocklistShipping()
    private var reconnectDelay: TimeInterval = 1

    override init() {
        (statusStream, status) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(8))
        (connectionEvents, events) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (trafficSamples, traffic) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (pendingAlerts, alerts) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1_000))
        super.init()
    }

    static var extensionIsEmbedded: Bool { FileManager.default.fileExists(atPath: embeddedExtensionURL.path) }

    private static var embeddedExtensionURL: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Library/SystemExtensions/\(FilterIPC.extensionBundleID).systemextension")
    }

    static let machServiceName: String? = FilterIPC.machServiceName(extensionInfo: Bundle(url: embeddedExtensionURL)?.infoDictionary)

    static let teamID: String? = OwnSignature.teamID

    static var extensionCodeRequirement: String? {
        teamID.map { teamID in "anchor apple generic and identifier \"\(FilterIPC.extensionBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\"" }
    }


    func start() async {
        queue.async {
            guard !self.started else { return }
            self.started = true
            guard Self.extensionIsEmbedded else {
                self.status.yield(.unavailable(reason: "The filter extension is not part of this build"))
                return
            }
            guard Self.teamID != nil else {
                self.status.yield(.unavailable(reason: "This build is not signed by a developer team"))
                return
            }
            self.status.yield(.unavailable(reason: "Installing the filter extension…"))
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: FilterIPC.extensionBundleID, queue: self.queue)
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func stop() async {
        queue.async {
            self.started = false
            self.activated = false
            self.connection?.invalidate()
            self.connection = nil
        }
    }

    func apply(configuration: FilterConfiguration) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let pending = OSAllocatedUnfairLock<CheckedContinuation<Void, Never>?>(initialState: continuation)
            let finish: @Sendable () -> Void = { pending.withLock { $0.take() }?.resume() }
            queue.async {
                self.lastConfiguration = configuration
                self.sendConfiguration(finished: finish)
            }
            queue.asyncAfter(deadline: .now() + 2, execute: finish)
        }
    }

    private func sendConfiguration(retrying: Bool = true, finished: @escaping @Sendable () -> Void = {}) {
        guard let configuration = lastConfiguration, let provider = proxy(),
              let data = FilterIPC.encode(shipping.update(for: configuration)) else { finished(); return }
        watch.sent(data, at: Date())
        provider.apply(configuration: data) { [weak self, log] accepted in
            guard !accepted, let backend = self else { finished(); return }
            guard retrying else {
                log.error("the filter extension rejected the configuration")
                finished()
                return
            }
            backend.queue.async {
                backend.shipping.reset()
                backend.sendConfiguration(retrying: false, finished: finished)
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
        queue.async {
            self.shipping.reset()
            self.sendConfiguration()
            self.beat()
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
                if backend.watch.heard(digest: digest, at: Date()) {
                    backend.shipping.reset()
                    backend.sendConfiguration()
                }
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
        queue.async {
            self.wantsEnabled = enabled
            guard self.activated else { return }
            self.setFilterConfiguration(enabled: enabled)
        }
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
                guard isRegistered, askFailures < 3, let connection else { continuation.resume(returning: nil); return }
                let pending = OSAllocatedUnfairLock<CheckedContinuation<Value?, Never>?>(initialState: continuation)
                @Sendable func finish(_ value: Value?) -> Bool {
                    let waiting = pending.withLock { current in defer { current = nil }; return current }
                    waiting?.resume(returning: value)
                    return waiting != nil
                }
                let failed: @Sendable () -> Void = { [weak self] in
                    guard finish(nil), let backend = self else { return }
                    backend.log.error("The filter did not send \(what, privacy: .public)")
                    backend.queue.async { backend.askFailures += 1 }
                }
                guard let provider = connection.remoteObjectProxyWithErrorHandler({ _ in failed() }) as? FilterProviderXPC
                else { _ = finish(nil); return }
                request(provider) { [weak self] data in
                    guard finish(FilterIPC.decode(Value.self, from: data)), let backend = self else { return }
                    backend.queue.async { backend.askFailures = 0 }
                }
                queue.asyncAfter(deadline: .now() + timeout) { failed() }
            }
        }
    }

    func resolve(alert: PendingAlert, decision: AlertDecision) async {
        queue.async { self.proxy()?.resolve(alertID: alert.id.uuidString, allow: decision.action == .allow, origin: decision.origin.rawValue) }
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
                else { report(.failed("the filter rejected the settings")) }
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
        case .invalid: .failed("not configured")
        case .disconnected, .disconnecting: .inactive
        @unknown default: .inactive
        }
    }


    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        status.yield(.unavailable(reason: "Allow “eNGF” in System Settings › General › Login Items & Extensions › Network Extensions"))
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        guard result == .completed else {
            status.yield(.unavailable(reason: "Restart your Mac to finish installing the filter extension"))
            return
        }
        activated = true
        setFilterConfiguration(enabled: wantsEnabled)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        log.error("activation failed: \(error.localizedDescription, privacy: .public)")
        status.yield(.unavailable(reason: "The filter extension could not be installed (\(error.localizedDescription))"))
    }


    private func setFilterConfiguration(enabled: Bool) {
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { [weak self] error in
            guard let self else { return }
            if let error { self.fail("The filter configuration could not be read", error); return }
            if manager.providerConfiguration == nil {
                let config = NEFilterProviderConfiguration()
                config.filterSockets = true
                config.filterPackets = false
                manager.providerConfiguration = config
                manager.localizedDescription = "eNGF"
            }
            manager.isEnabled = enabled
            manager.saveToPreferences { error in
                if let error { self.fail("The filter was not allowed in System Settings", error); return }
                self.queue.async {
                    if enabled {
                        self.connect()
                    } else {
                        if let report = self.reportDNS {
                            self.dnsDecision &+= 1
                            self.configureDNSProxy(enabled: false, report: report)
                        }
                        self.syncRouting(force: true)
                        self.stopHeartbeat()
                        self.connection?.invalidate()
                        self.connection = nil
                        self.status.yield(.off)
                    }
                }
            }
        }
    }

    private func fail(_ message: String, _ error: Error) {
        log.error("\(message, privacy: .public): \(error.localizedDescription, privacy: .public)")
        status.yield(.unavailable(reason: "\(message) (\(error.localizedDescription))"))
    }


    private func connect() {
        guard started, let requirement = Self.extensionCodeRequirement else { return }
        guard let name = Self.machServiceName else {
            status.yield(.unavailable(reason: "The filter extension in this build has no service name"))
            return
        }
        connection?.invalidate()
        let c = NSXPCConnection(machServiceName: name, options: [])
        c.remoteObjectInterface = NSXPCInterface(with: FilterProviderXPC.self)
        c.exportedInterface = NSXPCInterface(with: FilterAppXPC.self)
        c.exportedObject = self
        c.setCodeSigningRequirement(requirement)
        let token = ObjectIdentifier(c)
        let lost: @Sendable () -> Void = { [weak self] in
            guard let backend = self else { return }
            backend.queue.async { backend.connectionLost(token) }
        }
        c.invalidationHandler = lost
        c.interruptionHandler = lost
        connection = c
        c.resume()
        guard let provider = proxy() else { return }
        provider.register { [weak self] _ in
            guard let backend = self else { return }
            backend.queue.async { backend.registered() }
        }
    }

    private func connectionLost(_ token: ObjectIdentifier) {
        guard let current = connection, ObjectIdentifier(current) == token else { return }
        connection = nil
        stopHeartbeat()
        guard started, wantsEnabled else { return }
        status.yield(.unavailable(reason: "Lost contact with the filter extension; reconnecting"))
        let delay = reconnectDelay
        reconnectDelay = min(delay * 2, 30)
        queue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let backend = self else { return }
            if backend.connection == nil { backend.connect() }
        }
    }

    private func registered() {
        reconnectDelay = 1
        shipping.reset()
        sendConfiguration()
        proxy()?.setEnabled(wantsEnabled) { _ in }
        sendCountryDatabase()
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
            switch event {
            case .opened(let c): events.yield(.opened(c))
            case .traffic(let id, let sent, let received, let at): events.yield(.traffic(id: id, bytesSent: sent, bytesReceived: received, at: at))
            case .closed(let id, let at): events.yield(.closed(id: id, at: at))
            case .sample(let app, let bytesIn, let bytesOut, let at): traffic.yield(TrafficSampleEvent(app: app, at: at, bytesIn: bytesIn, bytesOut: bytesOut))
            case .alert(let alert): alerts.yield(alert)
            case .alertClosed(let id): events.yield(.alertWithdrawn(id: id))
            case .dnsCommand(let found): events.yield(.dnsCommand(found))
            case .inspected(let report): events.yield(.inspected(report))
            case .routed(let id, let outcome): events.yield(.routed(id: id, outcome: outcome))
            case .configurationFault(let fault):
                queue.async {
                    self.watch.reported(fault)
                    self.reportHealth?(self.watch.health)
                }
                events.yield(.configurationFault(fault))
            case .configurationReverted(let notice): events.yield(.configurationReverted(notice))
            }
        }
    }
}

actor FailoverBackend: FilterBackend {
    nonisolated let id = "failover"
    nonisolated let statusStream: AsyncStream<FilterStatus>
    nonisolated let connectionEvents: AsyncStream<ConnectionEvent>
    nonisolated let trafficSamples: AsyncStream<TrafficSampleEvent>
    nonisolated let pendingAlerts: AsyncStream<PendingAlert>

    private let status: AsyncStream<FilterStatus>.Continuation
    private let events: AsyncStream<ConnectionEvent>.Continuation
    private let traffic: AsyncStream<TrafficSampleEvent>.Continuation
    private let alerts: AsyncStream<PendingAlert>.Continuation

    private let primary: any FilterBackend
    private let fallback: any FilterBackend
    private var usingPrimary = false
    private var fallbackRunning = false
    private var tasks: [Task<Void, Never>] = []
    private(set) var primaryProblem: String?

    init(primary: any FilterBackend, fallback: any FilterBackend) {
        self.primary = primary
        self.fallback = fallback
        (statusStream, status) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(8))
        (connectionEvents, events) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (trafficSamples, traffic) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (pendingAlerts, alerts) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1_000))
    }

    func start() async {
        guard tasks.isEmpty else { return }
        let (primary, fallback) = (primary, fallback)
        tasks = [
            Task { for await s in primary.statusStream { await self.primaryStatus(s) } },
            Task { for await e in primary.connectionEvents { self.forward(e, fromPrimary: true) } },
            Task { for await t in primary.trafficSamples { self.forward(t, fromPrimary: true) } },
            Task { for await a in primary.pendingAlerts { self.forward(a) } },
            Task { for await s in fallback.statusStream { self.fallbackStatus(s) } },
            Task { for await e in fallback.connectionEvents { self.forward(e, fromPrimary: false) } },
            Task { for await t in fallback.trafficSamples { self.forward(t, fromPrimary: false) } },
            Task { for await a in fallback.pendingAlerts { self.forwardFallback(a) } },
        ]
        await startFallback()
        await primary.start()
    }

    func stop() async {
        tasks.forEach { $0.cancel() }
        tasks.removeAll()
        await primary.stop()
        await fallback.stop()
        fallbackRunning = false
    }

    func apply(configuration: FilterConfiguration) async {
        await fallback.apply(configuration: configuration)
        await primary.apply(configuration: configuration)
    }

    func setEnabled(_ enabled: Bool) async { await primary.setEnabled(enabled) }

    func resolve(alert: PendingAlert, decision: AlertDecision) async { await primary.resolve(alert: alert, decision: decision) }

    func problem() -> String? { primaryProblem }

    private func primaryStatus(_ s: FilterStatus) async {
        switch s {
        case .active, .off:
            primaryProblem = nil
            usingPrimary = true
            if fallbackRunning { fallbackRunning = false; await fallback.stop() }
            status.yield(s)
        case .monitoringOnly, .unavailable:
            if case .unavailable(let reason) = s { primaryProblem = reason }
            usingPrimary = false
            await startFallback()
        }
    }

    private func startFallback() async {
        guard !fallbackRunning, !usingPrimary else { return }
        fallbackRunning = true
        await fallback.start()
    }

    private func fallbackStatus(_ s: FilterStatus) { if !usingPrimary { status.yield(s) } }
    private func forward(_ e: ConnectionEvent, fromPrimary: Bool) { if fromPrimary == usingPrimary { events.yield(e) } }
    private func forward(_ t: TrafficSampleEvent, fromPrimary: Bool) { if fromPrimary == usingPrimary { traffic.yield(t) } }
    private func forward(_ a: PendingAlert) { alerts.yield(a) }
    private func forwardFallback(_ a: PendingAlert) { if !usingPrimary { alerts.yield(a) } }
}
