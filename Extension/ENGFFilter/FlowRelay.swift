import Foundation
@preconcurrency import NetworkExtension
import Network
import ENGFCore
import os

final class FlowRelay: @unchecked Sendable {
    struct Rules: Sendable {
        let change: @Sendable () -> UInt64
        let isStale: @Sendable (FlowRelay) -> Bool
        let interface: @Sendable (String) -> NWInterface?
        let networks: @Sendable () -> [String: NetworkSignature]
        let vpnServices: @Sendable () -> VPNServices?
        let route: @Sendable (Network.NWEndpoint, Bool) -> (decision: RouteDecision?, isDenied: Bool)
        let rewriteWays: @Sendable (RouteTarget, UInt16, String?, String?, Bool) -> Set<String>
        let ways: @Sendable (Network.NWEndpoint?, RouteTarget?, String?, Bool) -> Set<String>
        let finished: @Sendable (FlowRelay) -> Void
    }

    private final class Link: @unchecked Sendable {
        let endpoint: Network.NWEndpoint
        let path: RoutingTable.DatagramPath
        let isRouted: Bool
        var connection: NWConnection?
        var arrived: Data?
        var ways: Set<String> = []
        var pass: RelayPasses.Pass?

        init(endpoint: Network.NWEndpoint, path: RoutingTable.DatagramPath, isRouted: Bool) {
            (self.endpoint, self.path, self.isRouted) = (endpoint, path, isRouted)
        }

        func close() {
            connection?.cancel()
            pass.map(TransparentProxyProvider.passes.remove)
            pass = nil
        }
    }

    let request: ConnectionRequest
    let decision: RouteDecision
    let filterFlow: UUID?
    let routesToNetwork: Bool
    let requiredNetworks: Set<NetworkSignature>?
    let isDirect: Bool
    private let flow: NEAppProxyFlow
    private let remote: Network.NWEndpoint
    private let transport: TransportProtocol
    private let rules: Rules
    private let queue = DispatchQueue(label: FilterIPC.extensionBundleID + ".relay")
    private let turn = TransparentProxyProvider.scheduler.newFlow()
    private let relay: Relay
    private var spec: RelaySpec
    private var routeCheckedAt: UInt64
    private var priority: ServiceClass?
    private var isDone = false
    private var isRunning = false
    private var links: [UInt64: Link] = [:]
    private var numbers: [Network.NWEndpoint: UInt32]
    private var endpoints: [UInt32: Network.NWEndpoint]
    private var lastNumber: UInt32 = 0
    private var localEndpoint: Network.NWEndpoint?
    private var outgoing: Data?
    private var incoming: Data?
    private var batch: [(Data, Network.NWEndpoint)] = []
    private var held: [(data: Data, endpoint: Network.NWEndpoint, to: UInt32)] = []
    private var turnDone: (@Sendable () -> Void)?
    private var batchDone: (@Sendable () -> Void)?

    private static let maxNumbers = 1_024

    init(flow: NEAppProxyFlow, remote: Network.NWEndpoint, transport: TransportProtocol, request: ConnectionRequest,
         decision: RouteDecision, spec: RelaySpec, filterFlow: UUID?, change: UInt64, rules: Rules) {
        (self.flow, self.remote, self.transport, self.request, self.decision) = (flow, remote, transport, request, decision)
        (self.spec, self.filterFlow, self.rules, self.priority) = (spec, filterFlow, rules, spec.serviceClass)
        (self.routesToNetwork, self.requiredNetworks, self.isDirect) = (spec.requiredNetworks != nil, spec.requiredNetworks, spec.target == nil)
        self.routeCheckedAt = change
        (self.numbers, self.endpoints) = ([remote: 0], [0: remote])
        let target: Relay.Target = switch spec.target {
        case nil: .direct
        case .socks5?, .httpConnect?: .proxy
        case .endpoint?: .otherServer
        case .interface?, .profileNetwork?, .vpn?, .unsupported?: .interface
        }
        self.relay = Relay(isTCP: transport == .tcp, target: target, fallsBack: spec.directRetry != nil, limit: spec.speedLimit, limiter: TransparentProxyProvider.limiter)
    }

    private func inTurn(_ step: @escaping RelayScheduler.Work) {
        TransparentProxyProvider.scheduler.submit(flow: turn, priority: priority, on: queue, step)
    }

    func start() {
        queue.async { [self] in run() }
    }

    func end() {
        queue.async { [self] in tell(.ended) }
    }

    func recheck() {
        queue.async { [self] in
            guard !isDone else { return }
            tell(.changed(isRouteKept: isRouteKept()))
        }
    }


    private func tell(_ event: Relay.Event) {
        guard !isDone else { return }
        relay.tell(event, change: rules.change())
        run()
    }

    private func run() {
        guard !isRunning else { return }
        isRunning = true
        defer { isRunning = false }
        while !isDone, let step = relay.next(change: rules.change()) { perform(step) }
    }

    private func perform(_ step: Relay.Step) {
        switch step {
        case .takeTurn(let part, let place): takeTurn(part, place)
        case .pause(let seconds, let part, let place):
            queue.asyncAfter(deadline: .now() + seconds) { [weak self] in self?.tell(.woke(part, place)) }
        case .judge(let place, let path, let isRouted, let isActive):
            guard let link = links[place.link] ?? endpoints[place.to].map({ Link(endpoint: $0, path: path, isRouted: isRouted) }) else { tell(.judged(.refused)); return }
            links[place.link] = link
            tell(.judged(judge(link, isActive: isActive)))
        case .look(let to):
            tell(.looked(isOther: endpoints[to].map { transport == .tcp ? otherServer(for: $0) != nil : goesToOtherServer($0) } ?? false))
        case .askFallback(let to):
            tell(.fallback(isDirect: endpoints[to].flatMap { rules.route($0, false).decision }?.ifUnavailable == .direct))
        case .connect(let place, let sharesPort): connect(place, sharesPort: sharesPort)
        case .close(let place, let isRefused, let dropsHeld):
            if isRefused {
                TransparentProxyProvider.log.info("dropped datagrams of \(self.request.app.name, privacy: .public) to a destination the rules do not let leave this way")
            }
            links.removeValue(forKey: place.link)?.close()
            if dropsHeld { held.removeAll { $0.to == place.to } }
        case .goDirect(let isRefused): goDirect(isRefused: isRefused)
        case .report(let place): reportVia(bound: links[place.link]?.connection?.currentPath?.availableInterfaces.first?.name)
        case .keepPort(let place): localEndpoint = links[place.link]?.connection?.currentPath?.localEndpoint
        case .open(let place): open(over: links[place.link]?.connection)
        case .finish(let end, let isRefused): ended(end, isRefused: isRefused)
        case .readApp, .readServer, .sendChunk, .endSending, .writeChunk, .endWriting: performStream(step)
        case .readDatagrams, .sendDatagram, .tooMany, .receive, .hold, .deliver, .deliverHeld: performDatagrams(step)
        }
    }

    private func takeTurn(_ part: Relay.Part, _ place: Relay.Place) {
        inTurn { [self] done in
            guard !isDone else { done(); return }
            if part == .batch { batchDone = done } else { turnDone = done }
            tell(.turn(part, place))
            endTurn()?()
        }
    }

    private func endTurn() -> (@Sendable () -> Void)? {
        defer { turnDone = nil }
        return turnDone
    }


    private func judge(_ link: Link, isActive: Bool) -> Relay.Verdict {
        guard isRouteKept() else { return .stale }
        let isOther = link.endpoint != remote
        if isOther {
            let route = rules.route(link.endpoint, isActive)
            guard !route.isDenied else { return .refused }
            if isActive {
                guard RoutingTable.keepsDatagramPath(link.path, decision: route.decision, relayTarget: judgedTarget, openedBy: decision) else { return .moved }
            } else if !RoutingTable.allowsDatagram(to: route.decision, relayTarget: judgedTarget, openedBy: decision) { return .refused }
        }
        let bound = link.connection.map { $0.currentPath?.availableInterfaces.first?.name ?? RoutingTable.unknownInterface }
        guard !link.isRouted || isRouteThere(bound: bound) else { return .gone }
        guard link.path == .otherServer else {
            link.ways = rules.ways(isOther ? link.endpoint : nil, link.isRouted ? spec.target : nil, bound, isActive)
            return link.ways.isEmpty ? .refused : .admitted
        }
        guard let target = spec.target, let port = TransparentProxyProvider.hostPort(link.endpoint)?.port else { return .gone }
        let address = target.judgedAddress(reached: link.connection.flatMap(reachedAddress))
        guard link.connection == nil || address != nil else { return .gone }
        link.ways = rules.rewriteWays(target, port, address, bound, isActive)
        return link.ways.isEmpty ? .gone : .admitted
    }

    private func isRouteKept() -> Bool {
        let change = rules.change()
        guard change != routeCheckedAt else { return true }
        guard !rules.isStale(self) else { return false }
        routeCheckedAt = change
        return true
    }

    private func isRouteThere(bound: String?) -> Bool {
        guard spec.requiredNetworks == nil || spec.keepsNetwork(rules.networks()), spec.requiredVPN == nil || spec.keepsVPN(rules.vpnServices()) else { return false }
        guard let bound, case .interface(let name)? = spec.target else { return true }
        return bound == name || (bound == RoutingTable.unknownInterface && spec.requiredVPN == nil)
    }

    private func connect(_ place: Relay.Place, sharesPort: Bool) {
        guard let link = links[place.link], let parameters = parameters(),
              let destination = link.path == .otherServer ? otherServer(for: link.endpoint) : link.endpoint else { tell(.failed(place)); return }
        if transport != .tcp, link.path != .otherServer {
            parameters.allowLocalEndpointReuse = true
            parameters.requiredLocalEndpoint = sharesPort ? sharedLocalEndpoint(for: link.endpoint) : nil
        }
        let connection = NWConnection(to: destination, using: parameters)
        link.connection = connection
        link.pass = pass(for: link, to: destination)
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            self.queue.async { self.changed(place, to: state) }
        }
        connection.pathUpdateHandler = { [weak self] _ in
            guard let self else { return }
            self.queue.async { self.tell(.pathMoved(place)) }
        }
        connection.start(queue: queue)
    }

    private func pass(for link: Link, to destination: Network.NWEndpoint) -> RelayPasses.Pass? {
        guard var place = TransparentProxyProvider.hostPort(destination).map({ ($0.host, $0.port) }) else { return nil }
        var isPinned = false
        switch link.isRouted ? spec.target : nil {
        case .socks5(let host, let port)?, .httpConnect(let host, let port)?: place = (host, port)
        case .interface?: isPinned = true
        default: break
        }
        return TransparentProxyProvider.passes.add(host: place.0, port: place.1, isUDP: transport != .tcp, interfaces: isPinned ? nil : link.ways)
    }

    private func changed(_ place: Relay.Place, to state: NWConnection.State) {
        switch state {
        case .ready: tell(.ready(place))
        case .preparing: tell(.preparing(place))
        case .waiting(let error):
            let isRefusal = if case .posix(let code) = error { RouteFailure.isDefiniteRefusal(target: spec.target, posixCode: code.rawValue) } else { false }
            tell(.waiting(place, isRefusal: isRefusal))
        case .failed: tell(.failed(place))
        case .cancelled, .setup: break
        @unknown default: break
        }
    }

    private func goDirect(isRefused: Bool) {
        TransparentProxyProvider.reportUnavailable(isRefused ? .refusedDirect : .direct, decision, filterFlow: filterFlow)
        TransparentProxyProvider.log.info("route unavailable, \(self.request.app.name, privacy: .public) goes directly")
        dropLinks()
        guard let retry = spec.directRetry else { finish(NEAppProxyFlowError(.refused)); return }
        spec = retry
        priority = retry.serviceClass
    }

    private func open(over connection: NWConnection?) {
        let used: NWInterface? = if transport == .tcp { connection?.currentPath?.availableInterfaces.first
        } else if case .interface(let name)? = spec.target { rules.interface(name) } else { nil }
        if let used { flow.interface = used }
        flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            guard let self else { return }
            self.queue.async { self.tell(.opened(isOK: error == nil)) }
        }
    }


    private func parameters() -> NWParameters? {
        let name: String? = if case .interface(let name)? = spec.target { name } else { nil }
        switch RelayParameters.make(spec, transport: transport, interface: name.flatMap(rules.interface)) {
        case .success(let parameters):
            flow.setMetadata(on: parameters)
            return parameters
        case .failure:
            return nil
        }
    }

    private func reportVia(bound: String?) {
        guard let filterFlow, let target = spec.target else { return }
        let used: String = if case .interface(let name) = target { bound ?? name } else { target.storedPhrase }
        FilterDataProvider.noteRoute(filterFlow: filterFlow, outcome: RouteOutcome(kind: .via, target: used, ruleID: decision.routeRuleID))
    }


    private func otherServer(for endpoint: Network.NWEndpoint) -> Network.NWEndpoint? {
        guard let port = TransparentProxyProvider.hostPort(endpoint)?.port, let server = spec.target?.rewritten(port: port),
              let serverPort = Network.NWEndpoint.Port(rawValue: server.port) else { return nil }
        return .hostPort(host: Network.NWEndpoint.Host(server.host), port: serverPort)
    }

    private func reachedAddress(of connection: NWConnection) -> String? {
        guard let found = connection.currentPath?.remoteEndpoint.flatMap(TransparentProxyProvider.hostPort), found.isAddress else { return nil }
        return found.host
    }


    private func performStream(_ step: Relay.Step) {
        guard let tcp = flow as? NEAppProxyTCPFlow else { tell(.ended); return }
        switch step {
        case .readApp:
            tcp.readData { [weak self] data, error in
                guard let self else { return }
                self.queue.async {
                    guard error == nil, let data else { self.tell(.ended); return }
                    self.outgoing = data
                    self.tell(.appRead(bytes: data.count))
                }
            }
        case .readServer(let most):
            links.values.first?.connection?.receive(minimumIncompleteLength: 1, maximumLength: most) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                self.queue.async {
                    self.incoming = data
                    self.tell(.serverRead(bytes: data?.count ?? 0, isLast: isComplete, isFailed: error != nil))
                }
            }
        case .sendChunk(let place):
            let done = endTurn()
            links[place.link]?.connection?.send(content: outgoing, completion: .contentProcessed { [weak self] error in
                done?()
                guard let self else { return }
                self.queue.async { self.tell(.sent(isOK: error == nil)) }
            })
            outgoing = nil
        case .endSending(let place):
            links[place.link]?.connection?.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
        case .writeChunk:
            let done = endTurn()
            tcp.write(incoming ?? Data()) { [weak self] error in
                done?()
                guard let self else { return }
                self.queue.async { self.tell(.written(isOK: error == nil)) }
            }
            incoming = nil
        case .endWriting:
            tcp.closeWriteWithError(nil)
        default: break
        }
    }


    private func performDatagrams(_ step: Relay.Step) {
        guard let udp = flow as? NEAppProxyUDPFlow else { tell(.ended); return }
        switch step {
        case .readDatagrams:
            batchDone?()
            batchDone = nil
            batch = []
            udp.readDatagrams { [weak self] datagrams, error in
                guard let self else { return }
                self.queue.async { self.received(error == nil ? datagrams ?? [] : []) }
            }
        case .sendDatagram(let index, let place):
            links[place.link]?.connection?.send(content: batch[index].0, completion: .contentProcessed { [weak self] _ in
                guard let self else { return }
                self.queue.async { self.tell(.datagramSent) }
            })
        case .tooMany:
            TransparentProxyProvider.log.info("dropped a datagram of \(self.request.app.name, privacy: .public): too many destinations at once")
        case .receive(let place):
            links[place.link]?.connection?.receiveMessage { [weak self] data, _, _, error in
                guard let self else { return }
                self.queue.async {
                    self.links[place.link]?.arrived = data
                    self.tell(.arrived(place, bytes: error == nil ? data?.count ?? 0 : nil))
                }
            }
        case .hold(let place):
            guard let link = links[place.link], let data = link.arrived else { return }
            held.append((data, link.endpoint, place.to))
        case .deliver(let place):
            guard let link = links[place.link], let data = link.arrived else { return }
            link.arrived = nil
            write([(data, link.endpoint)], to: udp, then: { .delivered(place, isOK: $0) })
        case .deliverHeld(let count):
            let ready = held.prefix(count).map { ($0.data, $0.endpoint) }
            held.removeFirst(ready.count)
            write(ready, to: udp, then: { .heldDelivered(isOK: $0) })
        default: break
        }
    }

    private func write(_ datagrams: [(Data, Network.NWEndpoint)], to udp: NEAppProxyUDPFlow, then event: @escaping @Sendable (Bool) -> Relay.Event) {
        let done = endTurn()
        udp.writeDatagrams(datagrams) { [weak self] error in
            done?()
            guard let self else { return }
            self.queue.async { self.tell(event(error == nil)) }
        }
    }

    private func received(_ datagrams: [(Data, Network.NWEndpoint)]) {
        guard !isDone else { return }
        if numbers.count > Self.maxNumbers {
            for (endpoint, number) in numbers where !relay.knows(number) { (numbers[endpoint], endpoints[number]) = (nil, nil) }
        }
        batch = datagrams
        relay.readOut(to: datagrams.map { number(of: $0.1) }, bytes: datagrams.map { Int64($0.0.count) }, change: rules.change())
        run()
    }

    private func number(of endpoint: Network.NWEndpoint) -> UInt32 {
        if let number = numbers[endpoint] { return number }
        lastNumber += 1
        (numbers[endpoint], endpoints[lastNumber]) = (lastNumber, endpoint)
        return lastNumber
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

    private func goesToOtherServer(_ endpoint: Network.NWEndpoint) -> Bool {
        otherServer(for: endpoint) != nil
            && RoutingTable.rewritesDatagram(to: endpoint == remote ? decision : rules.route(endpoint, false).decision, relayTarget: spec.target)
    }

    private var judgedTarget: RouteTarget? { spec.requiredNetworks != nil || spec.requiredVPN != nil ? decision.target : spec.target }


    private func ended(_ end: Relay.End, isRefused: Bool) {
        let name = request.app.name
        switch end {
        case .quiet: finish(nil)
        case .stale:
            TransparentProxyProvider.log.info("ended a relayed connection of \(name, privacy: .public): its route changed")
            finish(nil)
        case .unreachable, .lost:
            TransparentProxyProvider.log.info("ended a relayed connection of \(name, privacy: .public): it failed or may no longer go this way")
            finish(end == .lost ? nil : NEAppProxyFlowError(.hostUnreachable))
        case .refused:
            TransparentProxyProvider.reportUnavailable(isRefused ? .refusedBlocked : .blocked, decision, filterFlow: filterFlow)
            TransparentProxyProvider.log.info("closed a relayed connection of \(name, privacy: .public): it may not leave without its route")
            finish(NEAppProxyFlowError(.refused))
        }
    }

    private func dropLinks() {
        links.values.forEach { $0.close() }
        links.removeAll()
        localEndpoint = nil
    }

    private func finish(_ error: Error?) {
        guard !isDone else { return }
        isDone = true
        dropLinks()
        (outgoing, incoming) = (nil, nil)
        batch.removeAll()
        held.removeAll()
        batchDone?()
        batchDone = nil
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
        rules.finished(self)
    }
}
