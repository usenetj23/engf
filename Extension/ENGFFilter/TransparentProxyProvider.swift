import Foundation
@preconcurrency import NetworkExtension
import Network
import ENGFCore
import os

final class TransparentProxyProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling, @unchecked Sendable {
    fileprivate static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "route")
    private static let active = OSAllocatedUnfairLock<TransparentProxyProvider?>(uncheckedState: nil)
    private static let unidentified = OSAllocatedUnfairLock(initialState: 0)
    private static let unknownProgram = AppIdentity(name: "Unknown process", path: "", signing: CodeSigning(kind: .unsigned), id: "process:unknown")
    private static let interception = OSAllocatedUnfairLock(initialState: ProxyInterception())
    fileprivate static let limiter = SpeedLimiter()
    fileprivate static let scheduler = RelayScheduler()
    private static let firstPathWait = DispatchTimeInterval.seconds(2)

    private let lock = NSLock()
    private var relays: [ObjectIdentifier: FlowRelay] = [:]
    private var relayedFilterFlows: Set<UUID> = []
    private var interfaces: [String: NWInterface] = [:]
    private var networksByInterface: [String: NetworkSignature] = [:]
    private var vpn: VPNRouting?
    private let pathMonitor = NWPathMonitor()
    private let queue = DispatchQueue(label: FilterIPC.extensionBundleID + ".route")
    private let identities = AppIdentityResolver()
    private let addresses = InterfaceResolver()
    private var pendingStart: (start: Int, done: @Sendable (Error?) -> Void)?
    private var networkCheck: DispatchSourceTimer?
    private static let networkCheckSeconds = 2


    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        Self.active.withLockUnchecked { $0 = self }
        let start = Self.interception.withLock { $0.starting() }
        nonisolated(unsafe) let done = completionHandler
        queue.async { [self] in
            pendingStart = (start, { done($0) })
            pathMonitor.pathUpdateHandler = { [weak self] path in
                guard let self else { return }
                let up = Dictionary(path.availableInterfaces.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
                self.lock.withLock { self.interfaces = up }
                _ = self.refreshNetworks()
                self.refreshVPN(clients: true)
                self.applySettings()
                self.endRelaysOffNetwork()
                self.endRelaysOffVPN()
            }
            pathMonitor.start(queue: queue)
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + .seconds(Self.networkCheckSeconds), repeating: .seconds(Self.networkCheckSeconds), leeway: .milliseconds(200))
            timer.setEventHandler { [weak self] in
                self?.endRelaysOffNetwork()
                self?.refreshVPN(clients: false)
                self?.endRelaysOffVPN()
            }
            timer.resume()
            networkCheck = timer
            queue.asyncAfter(deadline: .now() + Self.firstPathWait) { [weak self] in self?.applySettings() }
        }
    }

    private func applySettings() {
        guard let (start, done) = pendingStart else { return }
        pendingStart = nil
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.includedNetworkRules = [
            NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0, protocol: .TCP, direction: .outbound),
            NENetworkRule(remoteNetworkEndpoint: nil, remotePrefix: 0, localNetworkEndpoint: nil, localPrefix: 0, protocol: .UDP, direction: .outbound),
        ]
        setTunnelNetworkSettings(settings) { error in
            Self.interception.withLock { $0.settingsApplied(start: start, failed: error != nil) }
            if let error { Self.log.error("proxy settings not applied: \(error.localizedDescription, privacy: .public)") } else {
                FilterDataProvider.proxyStartedIntercepting()
            }
            done(error)
        }
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        Self.active.withLockUnchecked { $0 = nil }
        Self.interception.withLock { $0.stopped() }
        pathMonitor.cancel()
        queue.async { [self] in networkCheck?.cancel(); networkCheck = nil }
        let open = lock.withLock { () -> [FlowRelay] in
            defer { relays.removeAll(); relayedFilterFlows.removeAll() }
            return Array(relays.values)
        }
        open.forEach { $0.end() }
        completionHandler()
    }

    static var isRunning: Bool { active.withLockUnchecked { $0 } != nil && interception.withLock { $0.isIntercepting } }

    static func relays(filterFlow id: UUID) -> Bool {
        guard let provider = active.withLockUnchecked({ $0 }) else { return false }
        return provider.lock.withLock { provider.relayedFilterFlows.contains(id) }
    }

    static func rulesChanged() {
        guard let provider = active.withLockUnchecked({ $0 }) else { return }
        provider.queue.async {
            provider.refreshVPN(clients: true)
            provider.endStaleRelays()
        }
    }

    static func vpnRouting() -> VPNRouting? {
        guard let provider = active.withLockUnchecked({ $0 }) else { return nil }
        return provider.lock.withLock { provider.vpn }
    }

    private func refreshVPN(clients: Bool) {
        guard FilterDataProvider.routingEngine()?.hasVPNRouteRules == true else {
            lock.withLock { vpn = nil }
            return
        }
        let services = VPNState.services()
        let kept = lock.withLock { vpn.map { ($0.clients, $0.providers) } }
        let (servers, providers) = if clients || kept == nil { (VPNServer.configured(), VPNServer.providers()) } else { kept ?? ([], []) }
        lock.withLock { vpn = VPNRouting(services: services, clients: servers, providers: providers) }
    }

    private func freshVPNServices() -> VPNServices? {
        guard lock.withLock({ vpn }) != nil else { return nil }
        let services = VPNState.services()
        return lock.withLock { () -> VPNServices? in
            guard vpn != nil else { return nil }
            vpn?.services = services
            return services
        }
    }

    private func endRelaysOffVPN() {
        let (open, current) = lock.withLock { (relays.values.filter(\.routesThroughVPN), vpn?.services) }
        open.forEach { $0.endIfOffVPN(current) }
    }

    private func endStaleRelays() {
        let (open, vpn) = lock.withLock { (Array(relays.values), vpn) }
        guard !open.isEmpty else { return }
        let engine = FilterDataProvider.routingEngine()
        let now = Date()
        let stale = open.filter { relay in
            engine.map {
                RoutingTable.shouldEnd(relay.request, relayedWith: relay.decision, requiredNetworks: relay.requiredNetworks, in: $0, now: now, vpn: vpn)
            } ?? true
        }
        stale.forEach { $0.end() }
        open.forEach { $0.rulesChanged() }
        let ended = stale.count
        if ended > 0 { Self.log.info("ended \(ended) relayed connections whose route changed") }
    }

    private func refreshNetworks() -> [String: NetworkSignature] {
        let current = NetworkSignatures.byInterface(subnets: addresses.linkSubnets(refreshing: true), routers: NetworkFingerprint.currentRouters())
        lock.withLock { networksByInterface = current }
        return current
    }

    private func endRelaysOffNetwork() {
        let open = lock.withLock { relays.values.filter(\.routesToNetwork) }
        guard !open.isEmpty else { return }
        let current = refreshNetworks()
        open.forEach { $0.endIfOffNetwork(current) }
    }


    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let tcp = flow as? NEAppProxyTCPFlow else { return false }
        return take(flow, remote: tcp.remoteFlowEndpoint, transport: .tcp)
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        let port = Self.hostPort(remoteEndpoint)?.port
        return take(flow, remote: remoteEndpoint, transport: port == 443 ? .quic : .udp)
    }

    private func take(_ flow: NEAppProxyFlow, remote: Network.NWEndpoint, transport: TransportProtocol) -> Bool {
        let filterFlow = flow.metaData.filterFlowIdentifier
        let mustRelay = filterFlow.map(FilterDataProvider.takeVPNAdmission) ?? false
        let engine = FilterDataProvider.routingEngine()
        let watchesVPN = engine?.hasVPNRouteRules == true
        guard let engine, engine.hasRelayRules, let target = Self.hostPort(remote), target.port != 53 else {
            return mustRelay ? Self.refuse(flow, "the flow could not be identified", filterFlow: filterFlow, decision: nil)
                : Self.decline(flow, filterFlow: filterFlow, watchesVPN: watchesVPN)
        }
        guard let app = application(of: flow, engine: engine) ?? filterFlow.flatMap(FilterDataProvider.trackedApp) else {
            if mustRelay { return Self.refuse(flow, "the flow could not be identified", filterFlow: filterFlow, decision: nil) }
            let claimed = flow.remoteHostname.flatMap { $0.isEmpty || IPAddress($0) != nil ? nil : $0 }
            let (unknown, alternative) = request(app: Self.unknownProgram, remote: target, claimed: claimed, transport: transport)
            guard let rule = RoutingTable.killSwitchForUnknownProgram(unknown, alternativeHost: alternative, in: engine) else {
                return Self.decline(flow, filterFlow: filterFlow, watchesVPN: watchesVPN)
            }
            let count = Self.unidentified.withLock { $0 += 1; return $0 }
            Self.log.error("closed a connection no program could be named for that a kill switch route may hold (\(count, privacy: .public) so far)")
            return Self.refuse(flow, "its program could not be identified", filterFlow: filterFlow, decision: nil, rule: rule)
        }
        let claimed = flow.remoteHostname.flatMap { $0.isEmpty || IPAddress($0) != nil ? nil : $0 }
        let (base, alternative) = request(app: app, remote: target, claimed: claimed, transport: transport)
        let vpn = lock.withLock { self.vpn }
        let (request, decision) = RoutingTable.route(for: base, alternativeHost: alternative, in: engine, vpn: vpn)
        let networks: RouteNetworks? = if case .profileNetwork(let id)? = decision?.target {
            lock.withLock { () -> RouteNetworks? in
                let kept = RouteNetworks(current: networksByInterface, bound: engine.configuration.routeNetworks)
                return kept.interface(for: id, among: Set(interfaces.keys)) == nil ? nil : kept
            } ?? RouteNetworks(current: refreshNetworks(), bound: engine.configuration.routeNetworks)
        } else { nil }
        let rewriteAdmitted = decision?.target.map { admitsRewrite(of: request, to: $0, port: target.port, resolved: nil, isOpen: false) } ?? false
        let (plan, relay) = lock.withLock { () -> (RoutePlan, FlowRelay?) in
            let plan = RoutingTable.plan(decision, transport: transport, availableInterfaces: Set(interfaces.keys), relaysOpen: relays.count,
                                         networks: networks, vpn: vpn?.services, rewriteAdmitted: rewriteAdmitted)
            guard case .relay(let spec) = plan, let decision, !mustRelay || spec.requiredVPN != nil else { return (plan, nil) }
            let relay = FlowRelay(flow: flow, remote: remote, transport: transport, request: request, decision: decision, spec: spec,
                                  filterFlow: filterFlow,
                                  interface: { [weak self] name in self?.lock.withLock { self?.interfaces[name] } },
                                  networks: { [weak self] in self?.refreshNetworks() ?? [:] },
                                  vpnServices: { [weak self] in self?.freshVPNServices() },
                                  routeTo: { [weak self] endpoint, isOpen in self?.route(from: request, to: endpoint, isOpen: isOpen) ?? (nil, true) },
                                  admitsRewrite: { [weak self] target, port, resolved, isOpen in
                                      self?.admitsRewrite(of: request, to: target, port: port, resolved: resolved, isOpen: isOpen) ?? false
                                  },
                                  finished: { [weak self] relay in self?.forget(relay) })
            relays[ObjectIdentifier(relay)] = relay
            if let filterFlow { relayedFilterFlows.insert(filterFlow) }
            return (plan, relay)
        }
        switch plan {
        case .direct:
            if mustRelay { return Self.refuse(flow, "its route through a VPN no longer applies", filterFlow: filterFlow, decision: decision) }
            if let decision { Self.reportUnavailable(.direct, decision, filterFlow: filterFlow) }
            return Self.decline(flow, filterFlow: filterFlow, watchesVPN: watchesVPN)
        case .block:
            if let decision { Self.reportUnavailable(.blocked, decision, filterFlow: filterFlow) }
            Self.log.info("kill switch closed a connection of \(request.app.name, privacy: .public)")
            let refused = NEAppProxyFlowError(.refused)
            flow.closeReadWithError(refused)
            flow.closeWriteWithError(refused)
            return true
        case .relay:
            guard let relay else {
                return mustRelay ? Self.refuse(flow, "its relay would not go through a VPN", filterFlow: filterFlow, decision: decision)
                    : Self.decline(flow, filterFlow: filterFlow, watchesVPN: watchesVPN)
            }
            if let decision, decision.target != nil, relay.isDirect { Self.reportUnavailable(.direct, decision, filterFlow: filterFlow) }
            relay.start()
            return true
        }
    }

    private static func decline(_ flow: NEAppProxyFlow, filterFlow: UUID?, watchesVPN: Bool) -> Bool {
        guard watchesVPN, let filterFlow, FilterDataProvider.declineUnlessAdmitted(filterFlow) else { return false }
        return refuse(flow, "the filter let it through a VPN while the proxy declined it", filterFlow: filterFlow, decision: nil)
    }

    private static func refuse(_ flow: NEAppProxyFlow, _ why: String, filterFlow: UUID?, decision: RouteDecision?, rule: Rule? = nil) -> Bool {
        log.info("closed a connection the proxy could not route: \(why, privacy: .public)")
        if let filterFlow {
            let target = rule?.routeVia?.phrase ?? decision?.primaryTarget?.phrase ?? "a VPN"
            FilterDataProvider.noteRoute(filterFlow: filterFlow, outcome: RouteOutcome(kind: .blocked, target: target, ruleID: rule?.id ?? decision?.routeRuleID))
        }
        let refused = NEAppProxyFlowError(.refused)
        flow.closeReadWithError(refused)
        flow.closeWriteWithError(refused)
        return true
    }

    fileprivate static func reportUnavailable(_ kind: RouteOutcome.Kind, _ decision: RouteDecision, filterFlow: UUID?) {
        guard let filterFlow, let target = decision.target else { return }
        FilterDataProvider.noteRoute(filterFlow: filterFlow, outcome: RouteOutcome(kind: kind, target: target.phrase, ruleID: decision.routeRuleID))
    }

    private func forget(_ relay: FlowRelay) {
        lock.withLock {
            relays.removeValue(forKey: ObjectIdentifier(relay))
            if let id = relay.filterFlow { relayedFilterFlows.remove(id) }
        }
    }

    private func application(of flow: NEAppProxyFlow, engine: RuleEngine) -> AppIdentity? {
        guard let token = flow.metaData.sourceAppAuditToken, token.count == MemoryLayout<audit_token_t>.size else { return nil }
        let audit = token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        let pid = audit_token_to_pid(audit)
        guard pid > 0 else { return nil }
        var app = identities.identity(auditToken: audit, fallbackName: "pid \(pid)")
        app.userID = audit_token_to_ruid(audit)
        app.startedByPath = ResponsibleProcess.executable(for: pid)
        app.script = InterpreterScript.shared.script(pid: pid, executable: app.path)
        if engine.needsResponsibleApp { app.responsible = identities.responsibleApp(for: pid) }
        return app
    }

    private func request(app: AppIdentity, remote: (host: String, port: UInt16, isAddress: Bool), claimed: String?,
                         transport: TransportProtocol) -> (ConnectionRequest, String??) {
        let ip = remote.isAddress ? remote.host : nil
        let attribution = ip.map { FilterDataProvider.hostAttribution(claimed: claimed, address: $0, scope: app.id, at: Date()) }
            ?? HostAttribution(primary: claimed ?? remote.host)
        let interface = ip.flatMap { addresses.interface(routingTo: $0) } ?? NetworkInterface(name: RoutingTable.unknownInterface, kind: .other)
        let request = ConnectionRequest(app: app, host: attribution.primary, ip: ip, port: remote.port, transport: transport,
                                        direction: .outgoing, interface: interface,
                                        onLocalSubnet: ip.map(addresses.isOnLocalSubnet) ?? false,
                                        onLinkSubnet: ip.map(addresses.isOnLinkSubnet) ?? false,
                                        onSubnetBroadcast: ip.map(addresses.isSubnetBroadcast) ?? false)
        return (request, attribution.alternative)
    }

    fileprivate func route(from base: ConnectionRequest, to endpoint: Network.NWEndpoint, isOpen: Bool) -> (decision: RouteDecision?, isDenied: Bool) {
        guard let engine = FilterDataProvider.routingEngine(), let target = Self.hostPort(endpoint) else { return (nil, true) }
        let transport: TransportProtocol = target.port == 443 ? .quic : .udp
        let (request, alternative) = request(app: base.app, remote: target, claimed: nil, transport: transport)
        let vpn = lock.withLock { vpn }
        let decision = RoutingTable.route(for: request, alternativeHost: alternative, in: engine, isOpen: isOpen, vpn: vpn).decision
        return (decision, RoutingTable.deniesDatagram(request, alternativeHost: alternative, in: engine, isOpen: isOpen, vpn: vpn))
    }

    fileprivate func admitsRewrite(of base: ConnectionRequest, to target: RouteTarget, port: UInt16, resolved: String?, isOpen: Bool) -> Bool {
        guard let engine = FilterDataProvider.routingEngine(), let server = target.rewritten(port: port) else { return false }
        let isName = IPAddress(server.host) == nil
        let address = target.judgedAddress(reached: resolved)
        let transport: TransportProtocol = base.transport == .tcp ? .tcp : server.port == 443 ? .quic : .udp
        var (request, alternative) = request(app: base.app, remote: (address ?? server.host, server.port, address != nil), claimed: nil, transport: transport)
        if isName {
            (request.host, alternative) = (DomainName.normalize(server.host), nil)
            if address == nil { request.interface = base.interface }
        }
        return RoutingTable.admitsRewrite(request, alternativeHost: alternative, to: target, in: engine, isOpen: isOpen, vpn: lock.withLock { vpn })
    }

    fileprivate static func hostPort(_ endpoint: Network.NWEndpoint) -> (host: String, port: UInt16, isAddress: Bool)? {
        guard case .hostPort(let host, let port) = endpoint else { return nil }
        switch host {
        case .ipv4(let address): return ("\(address)".split(separator: "%").first.map(String.init) ?? "\(address)", port.rawValue, true)
        case .ipv6(let address): return ("\(address)".split(separator: "%").first.map(String.init) ?? "\(address)", port.rawValue, true)
        case .name(let name, _): return (name, port.rawValue, false)
        @unknown default: return nil
        }
    }
}

private final class FlowRelay: @unchecked Sendable {
    let request: ConnectionRequest
    let decision: RouteDecision
    let filterFlow: UUID?
    private let flow: NEAppProxyFlow
    private let remote: Network.NWEndpoint
    private let transport: TransportProtocol
    private var spec: RelaySpec
    private let interface: @Sendable (String) -> NWInterface?
    private let networks: @Sendable () -> [String: NetworkSignature]
    let routesToNetwork: Bool
    let requiredNetworks: Set<NetworkSignature>?
    let routesThroughVPN: Bool
    let isDirect: Bool
    private let vpnServices: @Sendable () -> VPNServices?
    private let routeTo: @Sendable (Network.NWEndpoint, Bool) -> (decision: RouteDecision?, isDenied: Bool)
    private let admitsRewrite: @Sendable (RouteTarget, UInt16, String?, Bool) -> Bool
    private let finished: @Sendable (FlowRelay) -> Void
    private let queue = DispatchQueue(label: FilterIPC.extensionBundleID + ".relay")
    private let turn = TransparentProxyProvider.scheduler.newFlow()
    private var priority: ServiceClass?
    private var connection: NWConnection?
    private var isOpen = false
    private var isDone = false
    private var sendingDone = false
    private var receivingDone = false

    private struct Peer { let connection: NWConnection; var lastUsed: Date; let path: RoutingTable.DatagramPath; var awaitsCheck: Bool }
    private var datagramPeers: [Network.NWEndpoint: Peer] = [:]
    private var remembered = DatagramMemory<Network.NWEndpoint>(capacity: maxDatagramPeers, lifetime: peerIdleSeconds)
    private var localEndpoint: Network.NWEndpoint?
    private var firstPeerReady = false
    private var pending: [(Data, Network.NWEndpoint)] = []
    private var sendsInFlight = 0
    private var isReading = false
    private var arriving: [(data: Data, endpoint: Network.NWEndpoint, due: TimeInterval)] = []
    private var isDelivering = false
    private var arrivalAllowance: DatagramAllowance?
    private var batchDone: (@Sendable () -> Void)?

    private static let chunk = 64 * 1024
    private static let droppedReadPause: TimeInterval = 0.05
    private static let peerIdleSeconds: TimeInterval = 60
    private static let maxDatagramPeers = FilterLimits.datagramPeers
    private static let routeGrace = DispatchTimeInterval.seconds(5)

    init(flow: NEAppProxyFlow, remote: Network.NWEndpoint, transport: TransportProtocol, request: ConnectionRequest,
         decision: RouteDecision, spec: RelaySpec, filterFlow: UUID?, interface: @escaping @Sendable (String) -> NWInterface?,
         networks: @escaping @Sendable () -> [String: NetworkSignature],
         vpnServices: @escaping @Sendable () -> VPNServices?,
         routeTo: @escaping @Sendable (Network.NWEndpoint, Bool) -> (decision: RouteDecision?, isDenied: Bool),
         admitsRewrite: @escaping @Sendable (RouteTarget, UInt16, String?, Bool) -> Bool, finished: @escaping @Sendable (FlowRelay) -> Void) {
        self.flow = flow; self.remote = remote; self.transport = transport; self.request = request; self.decision = decision
        self.spec = spec; self.filterFlow = filterFlow; self.interface = interface; self.networks = networks; self.routeTo = routeTo
        self.admitsRewrite = admitsRewrite
        self.finished = finished; self.routesToNetwork = spec.requiredNetworks != nil; self.requiredNetworks = spec.requiredNetworks
        self.arrivalAllowance = spec.speedLimit?.downBytesPerSecond.map(DatagramAllowance.init)
        self.isDirect = spec.target == nil; self.vpnServices = vpnServices; self.routesThroughVPN = spec.requiredVPN != nil; self.priority = spec.serviceClass
    }

    private func inTurn(_ step: @escaping RelayScheduler.Work) {
        TransparentProxyProvider.scheduler.submit(flow: turn, priority: priority, on: queue, step)
    }

    func endIfOffVPN(_ services: VPNServices?) {
        queue.async { [self] in
            guard !isDone, spec.requiredVPN != nil, !spec.keepsVPN(services) else { return }
            TransparentProxyProvider.log.info("ended a relayed connection of \(self.request.app.name, privacy: .public): its VPN disconnected or reconnected")
            finish(nil)
        }
    }

    private func stillOnVPN(bound: String? = nil, checksBound: Bool = false) -> Bool {
        guard let required = spec.requiredVPN else { return true }
        guard spec.keepsVPN(vpnServices()) else { return false }
        return !checksBound || bound == required.interface
    }

    func endIfOffNetwork(_ current: [String: NetworkSignature]) {
        queue.async { [self] in
            guard !isDone, !spec.keepsNetwork(current) else { return }
            TransparentProxyProvider.log.info("ended a relayed connection of \(self.request.app.name, privacy: .public): its interface left the route's network")
            finish(nil)
        }
    }

    private var stillOnNetwork: Bool { spec.requiredNetworks == nil || spec.keepsNetwork(networks()) }

    func start() {
        queue.async { [self] in
            inTurn { [self] done in
                defer { done() }
                guard !isDone else { return }
                if transport == .tcp { connect() } else { openDatagrams() }
            }
        }
    }

    func end() {
        queue.async { [self] in finish(nil) }
    }


    private func parameters() -> NWParameters? {
        let name: String? = if case .interface(let name)? = spec.target { name } else { nil }
        switch RelayParameters.make(spec, transport: transport, interface: name.flatMap(interface)) {
        case .success(let parameters):
            flow.setMetadata(on: parameters)
            return parameters
        case .failure:
            return nil
        }
    }

    private func reportVia(bound: String?) {
        guard let filterFlow, let target = spec.target else { return }
        let used: String = if case .interface(let name) = target { bound ?? name } else { target.phrase }
        FilterDataProvider.noteRoute(filterFlow: filterFlow, outcome: RouteOutcome(kind: .via, target: used, ruleID: decision.routeRuleID))
    }

    private func routeFailed() {
        guard !isDone else { return }
        connection?.cancel()
        connection = nil
        dropPeers()
        if spec.target != nil { TransparentProxyProvider.reportUnavailable(spec.directRetry == nil ? .blocked : .direct, decision, filterFlow: filterFlow) }
        guard let retry = spec.directRetry else {
            TransparentProxyProvider.log.info("route unavailable, kill switch closed a connection of \(self.request.app.name, privacy: .public)")
            finish(NEAppProxyFlowError(.refused))
            return
        }
        TransparentProxyProvider.log.info("route unavailable, \(self.request.app.name, privacy: .public) goes directly")
        spec = retry
        priority = retry.serviceClass
        if transport == .tcp { connect() }
    }

    private func afterGrace(_ check: @escaping @Sendable () -> Void) {
        queue.asyncAfter(deadline: .now() + Self.routeGrace) { [weak self] in
            guard let self, !self.isDone else { return }
            check()
        }
    }


    private func otherServer(for endpoint: Network.NWEndpoint) -> Network.NWEndpoint? {
        guard let port = TransparentProxyProvider.hostPort(endpoint)?.port, let server = spec.target?.rewritten(port: port),
              let serverPort = Network.NWEndpoint.Port(rawValue: server.port) else { return nil }
        return .hostPort(host: Network.NWEndpoint.Host(server.host), port: serverPort)
    }

    private func serverAdmitted(_ connection: NWConnection, for endpoint: Network.NWEndpoint, isOpen: Bool = false) -> Bool {
        guard let target = spec.target, case .endpoint = target else { return true }
        guard let port = TransparentProxyProvider.hostPort(endpoint)?.port,
              let address = target.judgedAddress(reached: reachedAddress(of: connection)) else { return false }
        return admitsRewrite(target, port, address, isOpen)
    }

    private func reachedAddress(of connection: NWConnection) -> String? {
        guard let found = connection.currentPath?.remoteEndpoint.flatMap(TransparentProxyProvider.hostPort), found.isAddress else { return nil }
        return found.host
    }

    func rulesChanged() {
        queue.async { [self] in
            guard !isDone else { return }
            remembered.forgetAll()
            let isRewritten = if case .endpoint? = decision.target { true } else { false }
            let server = !isRewritten ? nil : connection ?? datagramPeers[remote].flatMap { $0.path == .otherServer && !$0.awaitsCheck ? $0.connection : nil }
            if let server, transport != .tcp || isOpen, !serverAdmitted(server, for: remote, isOpen: true) {
                TransparentProxyProvider.log.info("ended a relayed connection of \(self.request.app.name, privacy: .public): the rules no longer allow the server it was sent to")
                finish(nil)
                return
            }
            guard transport != .tcp, isOpen else { return }
            for (endpoint, peer) in datagramPeers where endpoint != remote && !keeps(peer, for: endpoint) { forgetPeer(endpoint) }
            drainDatagrams()
        }
    }

    private func keeps(_ peer: Peer, for endpoint: Network.NWEndpoint) -> Bool {
        let route = routeTo(endpoint, true)
        guard !route.isDenied, RoutingTable.keepsDatagramPath(peer.path, decision: route.decision, relayTarget: judgedTarget, openedBy: decision) else { return false }
        return peer.path != .otherServer || peer.awaitsCheck || serverAdmitted(peer.connection, for: endpoint, isOpen: true)
    }


    private func connect() {
        guard let parameters = parameters() else { routeFailed(); return }
        let connection = NWConnection(to: otherServer(for: remote) ?? remote, using: parameters)
        self.connection = connection
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection else { return }
            self.queue.async { self.changed(connection, to: state) }
        }
        connection.start(queue: queue)
    }

    private func changed(_ connection: NWConnection, to state: NWConnection.State) {
        guard connection === self.connection, !isDone else { return }
        switch state {
        case .ready:
            guard !isOpen else { return }
            guard stillOnNetwork else {
                TransparentProxyProvider.log.info("the interface of a route to a known network moved to another network before connecting")
                routeFailed()
                return
            }
            guard stillOnVPN(bound: connection.currentPath?.availableInterfaces.first?.name, checksBound: true) else {
                TransparentProxyProvider.log.info("the VPN of a route disconnected or moved to another tunnel before connecting")
                routeFailed()
                return
            }
            guard serverAdmitted(connection, for: remote) else {
                TransparentProxyProvider.log.info("the rules do not allow the address of the server a route names")
                routeFailed()
                return
            }
            isOpen = true
            if let used = connection.currentPath?.availableInterfaces.first { flow.interface = used }
            reportVia(bound: connection.currentPath?.availableInterfaces.first?.name)
            flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
                guard let self else { return }
                self.queue.async {
                    if error != nil { self.finish(nil); return }
                    self.pumpToRemote()
                    self.pumpToApp()
                }
            }
        case .waiting(let error):
            if !isOpen, case .posix(let code) = error,
               RouteFailure.isDefiniteRefusal(target: spec.target, posixCode: code.rawValue) {
                routeFailed()
                return
            }
            guard !isOpen, spec.target != nil else { return }
            afterGrace { [weak self, weak connection] in
                guard let self, let connection, connection === self.connection, !self.isOpen,
                      case .waiting = connection.state else { return }
                self.routeFailed()
            }
        case .failed:
            if isOpen { finish(nil) } else if spec.target != nil { routeFailed() } else { finish(NEAppProxyFlowError(.hostUnreachable)) }
        case .cancelled, .setup, .preparing:
            break
        @unknown default:
            break
        }
    }

    private func pumpToRemote() {
        guard let tcp = flow as? NEAppProxyTCPFlow, let connection else { return }
        tcp.readData { [weak self] data, error in
            guard let self else { return }
            self.queue.async { self.sendToRemote(data, error: error, over: connection) }
        }
    }

    private func sendToRemote(_ data: Data?, error: Error?, over connection: NWConnection) {
        guard !isDone else { return }
        guard error == nil, let data else { finish(nil); return }
        if data.isEmpty {
            connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
            sendingDone = true
            finishIfBothDone()
            return
        }
        let wait = pace(.up, bytes: data.count)
        let send: @Sendable () -> Void = { [self] in
            inTurn { [self] done in
                guard !isDone else { done(); return }
                connection.send(content: data, completion: .contentProcessed { [weak self] error in
                    done()
                    guard let self else { return }
                    self.queue.async {
                        if error != nil { self.finish(nil) } else { self.pumpToRemote() }
                    }
                })
            }
        }
        if wait > 0 { queue.asyncAfter(deadline: .now() + wait, execute: send) } else { send() }
    }

    private func pace(_ direction: SpeedLimiter.Direction, bytes: Int) -> TimeInterval {
        guard let limit = spec.speedLimit else { return 0 }
        return TransparentProxyProvider.limiter.delay(app: request.app.id, direction: direction, bytes: bytes, limit: limit, now: Self.uptime)
    }

    private func paceDatagram(_ direction: SpeedLimiter.Direction, bytes: Int) -> TimeInterval? {
        guard let limit = spec.speedLimit else { return 0 }
        return TransparentProxyProvider.limiter.datagramDelay(app: request.app.id, direction: direction, bytes: bytes, limit: limit, now: Self.uptime)
    }

    private static var uptime: TimeInterval { Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000_000 }

    private func pumpToApp() {
        guard let connection else { return }
        let size = spec.speedLimit?.downBytesPerSecond.map { min(Self.chunk, max(2_048, $0 / 4)) } ?? Self.chunk
        connection.receive(minimumIncompleteLength: 1, maximumLength: size) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            self.queue.async { self.writeToApp(data, isComplete: isComplete, error: error) }
        }
    }

    private func writeToApp(_ data: Data?, isComplete: Bool, error: NWError?) {
        guard !isDone, let tcp = flow as? NEAppProxyTCPFlow else { return }
        guard let data, !data.isEmpty else {
            if error != nil { finish(nil) } else if isComplete { remoteFinished(tcp) } else { pumpToApp() }
            return
        }
        let write: @Sendable () -> Void = { [self] in
            inTurn { [self] done in
                guard !isDone else { done(); return }
                tcp.write(data) { [weak self] writeError in
                    done()
                    guard let self else { return }
                    self.queue.async {
                        guard !self.isDone else { return }
                        if writeError != nil || error != nil { self.finish(nil) } else if isComplete { self.remoteFinished(tcp) } else { self.pumpToApp() }
                    }
                }
            }
        }
        let wait = pace(.down, bytes: data.count)
        if wait > 0 { queue.asyncAfter(deadline: .now() + wait, execute: write) } else { write() }
    }

    private func remoteFinished(_ tcp: NEAppProxyTCPFlow) {
        tcp.closeWriteWithError(nil)
        receivingDone = true
        finishIfBothDone()
    }


    private func openDatagrams() {
        guard parameters() != nil, stillOnNetwork, stillOnVPN() else { routeFailed(); if !isDone { openDatagrams() }; return }
        if case .interface(let name)? = spec.target, let pinned = interface(name) { flow.interface = pinned }
        flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            guard let self else { return }
            self.queue.async {
                if error != nil { self.finish(nil); return }
                self.isOpen = true
                if case .interface(let name)? = self.spec.target { self.reportVia(bound: name) }
                self.readDatagrams()
            }
        }
    }

    private func readDatagrams() {
        guard !isDone, !isReading, let udp = flow as? NEAppProxyUDPFlow else { return }
        isReading = true
        udp.readDatagrams { [weak self] datagrams, error in
            guard let self else { return }
            self.queue.async { self.received(datagrams, error: error) }
        }
    }

    private func received(_ datagrams: [(Data, Network.NWEndpoint)]?, error: Error?) {
        guard !isDone else { isReading = false; return }
        guard error == nil, let datagrams, !datagrams.isEmpty else { isReading = false; finish(nil); return }
        let (kept, wait) = withinUploadLimit(datagrams)
        let send: @Sendable () -> Void = { [self] in
            inTurn { [self] done in
                isReading = false
                guard !isDone else { done(); return }
                batchDone = done
                pending = kept
                drainDatagrams()
            }
        }
        if wait > 0 { queue.asyncAfter(deadline: .now() + wait, execute: send) } else { send() }
    }

    private func withinUploadLimit(_ datagrams: [(Data, Network.NWEndpoint)]) -> (kept: [(Data, Network.NWEndpoint)], wait: TimeInterval) {
        guard let rate = spec.speedLimit?.upBytesPerSecond else { return (datagrams, 0) }
        var allowance = DatagramAllowance(bytesPerSecond: rate)
        var wait: TimeInterval = 0
        let kept = datagrams.filter { data, _ in
            guard allowance.admit(data.count) else { return false }
            guard let delay = paceDatagram(.up, bytes: data.count) else { allowance.release(data.count); return false }
            wait = max(wait, delay)
            return true
        }
        return (kept, kept.isEmpty ? Self.droppedReadPause : wait)
    }

    private enum PeerLookup { case send(NWConnection), wait, drop }

    private func drainDatagrams() {
        while !isDone, let (data, endpoint) = pending.first {
            switch peer(for: endpoint) {
            case .wait:
                return
            case .drop:
                pending.removeFirst()
            case .send(let connection):
                pending.removeFirst()
                sendsInFlight += 1
                connection.send(content: data, completion: .contentProcessed { [weak self] _ in
                    guard let self else { return }
                    self.queue.async {
                        self.sendsInFlight -= 1
                        self.readWhenIdle()
                    }
                })
            }
        }
        readWhenIdle()
    }

    private func readWhenIdle() {
        guard pending.isEmpty, sendsInFlight == 0 else { return }
        batchDone?()
        batchDone = nil
        readDatagrams()
    }

    private func peer(for endpoint: Network.NWEndpoint) -> PeerLookup {
        let now = Date()
        if let known = datagramPeers[endpoint] {
            if known.awaitsCheck { return .wait }
            datagramPeers[endpoint]?.lastUsed = now
            return .send(known.connection)
        }
        let outcome = remembered.outcome(for: endpoint, at: now)
        if outcome == .refused { return .drop }
        let server = outcome == .fallback ? nil : datagramServer(for: endpoint)
        if server == nil, !firstPeerReady, hasPeersOnSharedPort { return .wait }
        guard admits(endpoint) else { return .drop }
        forgetIdlePeers(at: now)
        guard datagramPeers.count < Self.maxDatagramPeers else {
            TransparentProxyProvider.log.info("dropped a datagram of \(self.request.app.name, privacy: .public): too many destinations at once")
            return .drop
        }
        guard let parameters = parameters() else {
            guard spec.target != nil else { return .drop }
            datagramRouteFailed()
            return .wait
        }
        if let server {
            guard serverAllowedBeforeConnecting(for: endpoint) else { otherServerFailed(for: endpoint); return .wait }
            let isName = spec.target?.judgedAddress(reached: nil) == nil
            return add(NWConnection(to: server, using: parameters), for: endpoint, path: .otherServer, awaitsCheck: isName, at: now)
        }
        parameters.allowLocalEndpointReuse = true
        parameters.requiredLocalEndpoint = sharedLocalEndpoint(for: endpoint)
        return add(NWConnection(to: endpoint, using: parameters), for: endpoint, path: outcome == .fallback ? .fallback : .itself, awaitsCheck: false, at: now)
    }

    private func sharedLocalEndpoint(for endpoint: Network.NWEndpoint) -> Network.NWEndpoint? {
        if case .interface? = spec.target { return localEndpoint }
        guard case .hostPort(_, let port)? = localEndpoint, case .hostPort(let host, _) = endpoint else { return nil }
        switch host {
        case .ipv4: return .hostPort(host: .ipv4(.any), port: port)
        case .ipv6: return .hostPort(host: .ipv6(.any), port: port)
        default: return nil
        }
    }

    private func datagramServer(for endpoint: Network.NWEndpoint) -> Network.NWEndpoint? {
        guard let server = otherServer(for: endpoint),
              RoutingTable.rewritesDatagram(to: endpoint == remote ? decision : routeTo(endpoint, false).decision, relayTarget: spec.target) else { return nil }
        return server
    }

    private func serverAllowedBeforeConnecting(for endpoint: Network.NWEndpoint) -> Bool {
        guard let target = spec.target, let port = TransparentProxyProvider.hostPort(endpoint)?.port else { return false }
        return admitsRewrite(target, port, nil, false)
    }

    private func otherServerFailed(for endpoint: Network.NWEndpoint) {
        datagramPeers.removeValue(forKey: endpoint)?.connection.cancel()
        if endpoint == remote { datagramRouteFailed(); return }
        let isDirect = routeTo(endpoint, false).decision?.ifUnavailable == .direct
        if !remembered.note(isDirect ? .fallback : .refused, for: endpoint, at: Date()) {
            pending.removeAll { $0.1 == endpoint }
        }
        drainDatagrams()
    }

    private func add(_ connection: NWConnection, for endpoint: Network.NWEndpoint, path: RoutingTable.DatagramPath, awaitsCheck: Bool, at now: Date) -> PeerLookup {
        datagramPeers[endpoint] = Peer(connection: connection, lastUsed: now, path: path, awaitsCheck: awaitsCheck)
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let self, let connection else { return }
            self.queue.async { self.peerChanged(connection, endpoint: endpoint, to: state) }
        }
        connection.start(queue: queue)
        receiveDatagrams(from: connection, endpoint: endpoint)
        return awaitsCheck ? .wait : .send(connection)
    }

    private var judgedTarget: RouteTarget? { spec.requiredNetworks != nil || spec.requiredVPN != nil ? decision.target : spec.target }

    private func admits(_ endpoint: Network.NWEndpoint) -> Bool {
        guard endpoint != remote else { return true }
        let (route, isDenied) = routeTo(endpoint, false)
        if isDenied {
            _ = remembered.note(.refused, for: endpoint, at: Date())
            TransparentProxyProvider.log.info("dropped datagrams of \(self.request.app.name, privacy: .public) to a destination the rules deny")
            return false
        }
        guard RoutingTable.allowsDatagram(to: route, relayTarget: judgedTarget, openedBy: decision) else {
            _ = remembered.note(.refused, for: endpoint, at: Date())
            TransparentProxyProvider.log.info("dropped datagrams of \(self.request.app.name, privacy: .public) to a destination whose kill switch routes it elsewhere")
            return false
        }
        if route?.target != decision.target || route?.serviceClass != decision.serviceClass {
            TransparentProxyProvider.log.info("\(self.request.app.name, privacy: .public) sends to a destination with another route; relayed as the flow was decided")
        }
        return true
    }

    private func forgetIdlePeers(at now: Date) {
        let idle = datagramPeers.filter { now.timeIntervalSince($0.value.lastUsed) > Self.peerIdleSeconds }
        for (endpoint, peer) in idle {
            peer.connection.cancel()
            datagramPeers[endpoint] = nil
        }
    }

    private func forgetPeer(_ endpoint: Network.NWEndpoint) {
        datagramPeers.removeValue(forKey: endpoint)?.connection.cancel()
        arrivalAllowance?.release(arriving.reduce(0) { $0 + ($1.endpoint == endpoint ? $1.data.count : 0) })
        arriving.removeAll { $0.endpoint == endpoint }
        if !hasPeersOnSharedPort { firstPeerReady = false; localEndpoint = nil }
    }

    private var hasPeersOnSharedPort: Bool { datagramPeers.values.contains { $0.path != .otherServer } }

    private func peerChanged(_ connection: NWConnection, endpoint: Network.NWEndpoint, to state: NWConnection.State) {
        guard let peer = datagramPeers[endpoint], peer.connection === connection, !isDone else { return }
        if peer.path == .otherServer { serverChanged(connection, endpoint: endpoint, to: state); return }
        let isRouted = if case .endpoint? = spec.target { false } else { spec.target != nil }
        switch state {
        case .ready:
            guard !firstPeerReady else { return }
            firstPeerReady = true
            localEndpoint = connection.currentPath?.localEndpoint
            drainDatagrams()
        case .waiting:
            guard isRouted else {
                forgetPeer(endpoint)
                drainDatagrams()
                return
            }
            afterGrace { [weak self, weak connection] in
                guard let self, let connection, self.datagramPeers[endpoint]?.connection === connection,
                      case .waiting = connection.state else { return }
                self.datagramRouteFailed()
            }
        case .failed:
            if isRouted { datagramRouteFailed(); return }
            forgetPeer(endpoint)
            drainDatagrams()
        default:
            break
        }
    }

    private func serverChanged(_ connection: NWConnection, endpoint: Network.NWEndpoint, to state: NWConnection.State) {
        switch state {
        case .ready:
            guard serverAdmitted(connection, for: endpoint) else {
                TransparentProxyProvider.log.info("the rules do not allow the address of the server a route names")
                otherServerFailed(for: endpoint)
                return
            }
            if endpoint == remote { reportVia(bound: nil) }
            guard datagramPeers[endpoint]?.awaitsCheck == true else { return }
            datagramPeers[endpoint]?.awaitsCheck = false
            drainDatagrams()
        case .waiting:
            afterGrace { [weak self, weak connection] in
                guard let self, let connection, self.datagramPeers[endpoint]?.connection === connection,
                      case .waiting = connection.state else { return }
                self.otherServerFailed(for: endpoint)
            }
        case .failed:
            otherServerFailed(for: endpoint)
        default:
            break
        }
    }

    private func datagramRouteFailed() {
        guard let retry = spec.directRetry else { routeFailed(); return }
        TransparentProxyProvider.reportUnavailable(.direct, decision, filterFlow: filterFlow)
        dropPeers()
        spec = retry
        priority = retry.serviceClass
        TransparentProxyProvider.log.info("route unavailable, \(self.request.app.name, privacy: .public) sends directly")
        drainDatagrams()
    }

    private func dropPeers() {
        datagramPeers.values.forEach { $0.connection.cancel() }
        datagramPeers.removeAll()
        remembered.forgetAll()
        firstPeerReady = false
        localEndpoint = nil
    }

    private func receiveDatagrams(from connection: NWConnection, endpoint: Network.NWEndpoint) {
        connection.receiveMessage { [weak self, weak connection] data, _, _, error in
            guard let connection else { return }
            guard let self else { return }
            self.queue.async { self.deliverDatagram(data, error: error, from: connection, endpoint: endpoint) }
        }
    }

    private func deliverDatagram(_ data: Data?, error: NWError?, from connection: NWConnection, endpoint: Network.NWEndpoint) {
        guard !isDone, datagramPeers[endpoint]?.connection === connection, error == nil, let udp = flow as? NEAppProxyUDPFlow else { return }
        datagramPeers[endpoint]?.lastUsed = Date()
        guard let data, !data.isEmpty else { receiveDatagrams(from: connection, endpoint: endpoint); return }
        if arrivalAllowance != nil {
            if arrivalAllowance?.admit(data.count) == true {
                if let wait = paceDatagram(.down, bytes: data.count) {
                    arriving.append((data, endpoint, Self.uptime + wait))
                    deliverArrived()
                } else {
                    arrivalAllowance?.release(data.count)
                }
            }
            receiveDatagrams(from: connection, endpoint: endpoint)
            return
        }
        inTurn { [self] done in
            guard !isDone, datagramPeers[endpoint]?.connection === connection else { done(); return }
            udp.writeDatagrams([(data, endpoint)]) { [weak self] writeError in
                done()
                guard let self else { return }
                self.queue.async {
                    if writeError != nil { self.finish(nil) } else { self.receiveDatagrams(from: connection, endpoint: endpoint) }
                }
            }
        }
    }

    private func deliverArrived() {
        guard !isDone, !isDelivering, let first = arriving.first, let udp = flow as? NEAppProxyUDPFlow else { return }
        isDelivering = true
        let now = Self.uptime
        guard first.due <= now else {
            queue.asyncAfter(deadline: .now() + (first.due - now)) { [weak self] in
                self?.isDelivering = false
                self?.deliverArrived()
            }
            return
        }
        inTurn { [self] done in
            guard !isDone else { done(); return }
            let ready = arriving.prefix { $0.due <= now }
            guard !ready.isEmpty else { isDelivering = false; done(); deliverArrived(); return }
            arriving.removeFirst(ready.count)
            udp.writeDatagrams(ready.map { ($0.data, $0.endpoint) }) { [weak self] error in
                done()
                guard let self else { return }
                self.queue.async {
                    self.arrivalAllowance?.release(ready.reduce(0) { $0 + $1.data.count })
                    self.isDelivering = false
                    if error != nil { self.finish(nil) } else { self.deliverArrived() }
                }
            }
        }
    }


    private func finishIfBothDone() {
        if sendingDone && receivingDone { finish(nil) }
    }

    private func finish(_ error: Error?) {
        guard !isDone else { return }
        isDone = true
        connection?.cancel()
        connection = nil
        dropPeers()
        pending.removeAll()
        arriving.removeAll()
        batchDone?()
        batchDone = nil
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        finished(self)
    }
}
