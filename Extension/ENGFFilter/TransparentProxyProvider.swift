import Foundation
@preconcurrency import NetworkExtension
import Network
import ENGFCore
import os

final class TransparentProxyProvider: NETransparentProxyProvider, NEAppProxyUDPFlowHandling, @unchecked Sendable {
    static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "route")
    private static let active = OSAllocatedUnfairLock<TransparentProxyProvider?>(uncheckedState: nil)
    private static let unidentified = OSAllocatedUnfairLock(initialState: 0)
    private static let unknownProgram = AppIdentity(name: "Unknown process", path: "", signing: CodeSigning(kind: .unsigned), id: "process:unknown")
    private static let interception = OSAllocatedUnfairLock(initialState: ProxyInterception())
    static let limiter = SpeedLimiter()
    static let scheduler = RelayScheduler()
    static let passes = RelayPasses()
    private static let firstPathWait = DispatchTimeInterval.seconds(2)

    private let changes = OSAllocatedUnfairLock(initialState: UInt64(0))
    private let sharedNetworks = SharedReading<[String: NetworkSignature]>()
    private let sharedServices = SharedReading<VPNServices?>()
    private let lock = NSLock()
    private var relays: [ObjectIdentifier: FlowRelay] = [:]
    private var relayedFilterFlows: Set<UUID> = []
    private var interfaces: [String: NWInterface] = [:]
    private var networksByInterface: [String: NetworkSignature] = [:]
    private var vpn: VPNRouting?
    private let pathMonitor = NWPathMonitor()
    private let queue = DispatchQueue(label: FilterIPC.extensionBundleID + ".route")
    private let identities = AppIdentityResolver.shared
    private let addresses = InterfaceResolver()
    private var pendingStart: (start: Int, done: @Sendable (Error?) -> Void)?
    private var networkCheck: DispatchSourceTimer?
    private var checkedChange: UInt64 = 0
    private static let networkCheckSeconds = 2


    override func startProxy(options: [String: Any]?, completionHandler: @escaping (Error?) -> Void) {
        Self.active.withLockUnchecked { $0 = self }
        let start = Self.interception.withLock { $0.starting() }
        nonisolated(unsafe) let done = completionHandler
        queue.async { [self] in
            pendingStart = (start, { done($0) })
            pathMonitor.pathUpdateHandler = { [weak self] path in
                guard let self else { return }
                self.addresses.forget()
                self.noteChange()
                let up = Dictionary(path.availableInterfaces.map { ($0.name, $0) }, uniquingKeysWith: { first, _ in first })
                self.lock.withLock { self.interfaces = up }
                _ = self.refreshNetworks()
                self.refreshVPN(clients: true)
                self.applySettings()
                self.noteChange()
                self.checkRelays()
            }
            pathMonitor.start(queue: queue)
            let timer = DispatchSource.makeTimerSource(queue: queue)
            timer.schedule(deadline: .now() + .seconds(Self.networkCheckSeconds), repeating: .seconds(Self.networkCheckSeconds), leeway: .milliseconds(200))
            timer.setEventHandler { [weak self] in
                guard let self else { return }
                if self.lock.withLock({ self.relays.values.contains(where: \.routesToNetwork) }) { _ = self.refreshNetworks() }
                self.refreshVPN(clients: false)
                self.checkRelays()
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
        provider.noteChange()
        provider.queue.async {
            provider.refreshVPN(clients: true)
            provider.checkRelays()
        }
    }

    private static var uptime: Duration { .nanoseconds(Int64(clamping: DispatchTime.now().uptimeNanoseconds)) }

    private func noteChange() { changes.withLock { $0 &+= 1 } }

    private func checkRelays() {
        let now = changes.withLock { $0 }
        guard now != checkedChange else { return }
        checkedChange = now
        lock.withLock { Array(relays.values) }.forEach { $0.recheck() }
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
        let isMoved = lock.withLock { () -> Bool in
            defer { vpn = VPNRouting(services: services, clients: servers, providers: providers) }
            return vpn?.services != services
        }
        if isMoved { servicesChanged() }
    }

    private func freshVPNServices() -> VPNServices? {
        guard lock.withLock({ vpn }) != nil else { return nil }
        let services = VPNState.services()
        let (known, isMoved) = lock.withLock { () -> (VPNServices?, Bool) in
            guard let old = vpn?.services else { return (nil, false) }
            vpn?.services = services
            return (services, old != services)
        }
        if isMoved { servicesChanged() }
        return known
    }

    private func servicesChanged() {
        addresses.forget()
        noteChange()
    }

    private func refreshNetworks() -> [String: NetworkSignature] {
        let current = NetworkSignatures.byInterface(subnets: addresses.linkSubnets(refreshing: true), routers: NetworkFingerprint.currentRouters())
        let isMoved = lock.withLock { () -> Bool in
            defer { networksByInterface = current }
            return networksByInterface != current
        }
        if isMoved { noteChange() }
        return current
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
        let change = changes.withLock { $0 }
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
        let rewriteAdmitted = decision?.target.map { !rewriteWays(of: request, to: $0, port: target.port, resolved: nil, bound: nil, isOpen: false).isEmpty } ?? false
        let refused = refusedWays(of: decision, for: base, alternative, networks: networks, vpn: vpn, in: engine)
        let (plan, relay) = lock.withLock { () -> (RoutePlan, FlowRelay?) in
            let plan = RoutingTable.plan(decision, transport: transport, availableInterfaces: Set(interfaces.keys).subtracting(refused.interfaces), relaysOpen: relays.count,
                                         networks: networks, vpn: vpn?.services, rewriteAdmitted: rewriteAdmitted, proxyRefused: refused.proxy)
            guard case .relay(let spec) = plan, let decision, !mustRelay || spec.requiredVPN != nil else { return (plan, nil) }
            let relay = FlowRelay(flow: flow, remote: remote, transport: transport, request: request, decision: decision, spec: spec,
                                  filterFlow: filterFlow, change: change, rules: rules(for: request, base: base, alternative))
            relays[ObjectIdentifier(relay)] = relay
            if let filterFlow { relayedFilterFlows.insert(filterFlow) }
            return (plan, relay)
        }
        let isRefused = !refused.interfaces.isEmpty || refused.proxy
        switch plan {
        case .direct:
            if mustRelay { return Self.refuse(flow, "its route through a VPN no longer applies", filterFlow: filterFlow, decision: decision) }
            if let decision { Self.reportUnavailable(isRefused ? .refusedDirect : .direct, decision, filterFlow: filterFlow) }
            return Self.decline(flow, filterFlow: filterFlow, watchesVPN: watchesVPN)
        case .block:
            if let decision { Self.reportUnavailable(isRefused ? .refusedBlocked : .blocked, decision, filterFlow: filterFlow) }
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
            if let decision, decision.target != nil, relay.isDirect { Self.reportUnavailable(isRefused ? .refusedDirect : .direct, decision, filterFlow: filterFlow) }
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
            let target = rule?.routeVia?.storedPhrase ?? decision?.primaryTarget?.storedPhrase ?? "a VPN"
            FilterDataProvider.noteRoute(filterFlow: filterFlow, outcome: RouteOutcome(kind: .blocked, target: target, ruleID: rule?.id ?? decision?.routeRuleID))
        }
        let refused = NEAppProxyFlowError(.refused)
        flow.closeReadWithError(refused)
        flow.closeWriteWithError(refused)
        return true
    }

    static func reportUnavailable(_ kind: RouteOutcome.Kind, _ decision: RouteDecision, filterFlow: UUID?) {
        guard let filterFlow, let target = decision.target else { return }
        FilterDataProvider.noteRoute(filterFlow: filterFlow, outcome: RouteOutcome(kind: kind, target: target.storedPhrase, ruleID: decision.routeRuleID))
    }

    private func rules(for request: ConnectionRequest, base: ConnectionRequest, _ alternative: String??) -> FlowRelay.Rules {
        FlowRelay.Rules(
            change: { [weak self] in self?.changes.withLock { $0 } ?? 0 },
            isStale: { [weak self] relay in
                guard let self, let engine = FilterDataProvider.routingEngine() else { return true }
                return RoutingTable.shouldEnd(relay.request, relayedWith: relay.decision, requiredNetworks: relay.requiredNetworks, in: engine, vpn: self.lock.withLock { self.vpn })
            },
            interface: { [weak self] name in self?.lock.withLock { self?.interfaces[name] } },
            networks: { [weak self] in
                self.map { my in my.sharedNetworks.value(change: { my.changes.withLock { $0 } }, now: { Self.uptime }) { my.refreshNetworks() } } ?? [:]
            },
            vpnServices: { [weak self] in
                self.flatMap { my in my.sharedServices.value(change: { my.changes.withLock { $0 } }, now: { Self.uptime }) { my.freshVPNServices() } }
            },
            route: { [weak self] endpoint, isOpen in self?.route(from: request, to: endpoint, isOpen: isOpen) ?? (nil, true) },
            rewriteWays: { [weak self] target, port, resolved, bound, isOpen in
                self?.rewriteWays(of: request, to: target, port: port, resolved: resolved, bound: bound, isOpen: isOpen) ?? []
            },
            ways: { [weak self] endpoint, target, bound, isOpen in
                self?.ways(of: base, alternative, to: endpoint, by: target, bound: bound, isOpen: isOpen) ?? []
            },
            finished: { [weak self] relay in self?.forget(relay) })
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
        app.script = InterpreterScript.shared.script(of: audit, executable: app.path)
        if engine.needsResponsibleApp { app.responsible = identities.responsibleApp(for: pid) }
        return app
    }

    private func request(app: AppIdentity, remote: (host: String, port: UInt16, isAddress: Bool), claimed: String?,
                         transport: TransportProtocol) -> (ConnectionRequest, String??) {
        let ip = remote.isAddress ? remote.host : nil
        let attribution = ip.map { FilterDataProvider.hostAttribution(claimed: claimed, address: $0, scope: app.id, at: Date()) }
            ?? HostAttribution(primary: claimed ?? remote.host)
        let interface = ip.flatMap { addresses.interface(routingTo: $0) } ?? NetworkInterface(name: RoutingTable.unknownInterface, kind: .other)
        var request = ConnectionRequest(app: app, host: attribution.primary, ip: ip, port: remote.port, transport: transport,
                                        direction: .outgoing, interface: interface,
                                        onLocalSubnet: ip.map(addresses.isOnLocalSubnet) ?? false,
                                        onLinkSubnet: ip.map(addresses.isOnLinkSubnet) ?? false,
                                        onSubnetBroadcast: ip.map(addresses.isSubnetBroadcast) ?? false)
        request.aliases = FilterDataProvider.aliases(of: [request.host, attribution.alternative ?? nil], scope: app.id, at: Date())
        return (request, attribution.alternative)
    }

    private func route(from base: ConnectionRequest, to endpoint: Network.NWEndpoint, isOpen: Bool) -> (decision: RouteDecision?, isDenied: Bool) {
        guard let engine = FilterDataProvider.routingEngine(), let target = Self.hostPort(endpoint) else { return (nil, true) }
        let transport: TransportProtocol = target.port == 443 ? .quic : .udp
        let (request, alternative) = request(app: base.app, remote: target, claimed: nil, transport: transport)
        let vpn = lock.withLock { vpn }
        let decision = RoutingTable.route(for: request, alternativeHost: alternative, in: engine, isOpen: isOpen, vpn: vpn).decision
        return (decision, RoutingTable.deniesDatagram(request, alternativeHost: alternative, in: engine, isOpen: isOpen, vpn: vpn))
    }

    private func rewriteWays(of base: ConnectionRequest, to target: RouteTarget, port: UInt16, resolved: String?, bound: String?, isOpen: Bool) -> Set<String> {
        guard let engine = FilterDataProvider.routingEngine(), let server = target.rewritten(port: port) else { return [] }
        let isName = IPAddress(server.host) == nil
        let address = target.judgedAddress(reached: resolved)
        let transport: TransportProtocol = base.transport == .tcp ? .tcp : server.port == 443 ? .quic : .udp
        var (request, alternative) = request(app: base.app, remote: (address ?? server.host, server.port, address != nil), claimed: nil, transport: transport)
        if isName {
            (request.host, alternative) = (DomainName.normalize(server.host), nil)
            if address == nil { request.interface = base.interface }
        }
        if let bound { request.interface = addresses.interface(named: bound) }
        let isAdmitted = RoutingTable.admitsRewrite(request, alternativeHost: alternative, to: target, in: engine, isOpen: isOpen, vpn: lock.withLock { vpn })
        return isAdmitted ? [request.interface.name] : []
    }

    private func refusedWays(of decision: RouteDecision?, for base: ConnectionRequest, _ alternative: String??, networks: RouteNetworks?, vpn: VPNRouting?,
                             in engine: RuleEngine) -> (interfaces: Set<String>, proxy: Bool) {
        guard let decision, let target = decision.target else { return ([], false) }
        let names: [String]
        switch target {
        case .interface: names = [target, decision.primaryTarget].compactMap { if case .interface(let name)? = $0 { name } else { nil } }
        case .profileNetwork: names = networks.map { Array($0.current.keys) } ?? []
        case .vpn: names = vpn?.services.services.compactMap(\.interface) ?? []
        case .socks5, .httpConnect: return ([], ways(of: base, alternative, to: nil, by: target, bound: nil, isOpen: false).isEmpty)
        case .endpoint, .unsupported: return ([], false)
        }
        let ways = Set(names).map { RouteExit(interface: addresses.interface(named: $0)) }
        let admitted = RoutingTable.admittedExits(base, alternativeHost: alternative, among: ways, in: engine, vpn: vpn)
        return (Set(ways.filter { !admitted.contains($0) }.map(\.interface.name)), false)
    }

    private func ways(of base: ConnectionRequest, _ alternative: String??, to endpoint: Network.NWEndpoint?, by target: RouteTarget?,
                      bound: String?, isOpen: Bool) -> Set<String> {
        guard let engine = FilterDataProvider.routingEngine() else { return [] }
        var (request, other) = (base, alternative)
        if let endpoint {
            guard let remote = Self.hostPort(endpoint) else { return [] }
            (request, other) = self.request(app: base.app, remote: remote, claimed: nil, transport: remote.port == 443 ? .quic : .udp)
        }
        func usual(to address: String?) -> [NetworkInterface] {
            guard let address else { return lock.withLock { Array(interfaces.keys) }.map(addresses.interface(named:)) }
            return [addresses.interface(routingTo: address) ?? NetworkInterface(name: RoutingTable.unknownInterface, kind: .other)]
        }
        let known = bound.map { [addresses.interface(named: $0)] }
        let exits: [RouteExit]
        switch target {
        case .interface(let name)?: exits = (known ?? [addresses.interface(named: name)]).map { RouteExit(interface: $0) }
        case .socks5(let host, _)?, .httpConnect(let host, _)?:
            exits = (known ?? usual(to: IPAddress(host) == nil ? nil : host)).map { RouteExit(interface: $0, by: .proxy) }
        case nil: exits = (known ?? usual(to: request.ip)).map { RouteExit(interface: $0, by: .system) }
        case .endpoint?, .profileNetwork?, .vpn?, .unsupported?: return []
        }
        let admitted = RoutingTable.admittedExits(request, alternativeHost: other, among: exits, in: engine, isOpen: isOpen, vpn: lock.withLock { vpn })
        return Set(admitted.map(\.interface.name))
    }

    static func hostPort(_ endpoint: Network.NWEndpoint) -> (host: String, port: UInt16, isAddress: Bool)? {
        guard case .hostPort(let host, let port) = endpoint else { return nil }
        switch host {
        case .ipv4(let address): return ("\(address)".split(separator: "%").first.map(String.init) ?? "\(address)", port.rawValue, true)
        case .ipv6(let address): return ("\(address)".split(separator: "%").first.map(String.init) ?? "\(address)", port.rawValue, true)
        case .name(let name, _): return (name, port.rawValue, false)
        @unknown default: return nil
        }
    }
}
