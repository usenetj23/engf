import Foundation

public actor SystemObserverBackend: FilterBackend {
    public nonisolated let id = "system-observer"
    public nonisolated let statusStream: AsyncStream<FilterStatus>
    public nonisolated let connectionEvents: AsyncStream<ConnectionEvent>
    public nonisolated let trafficSamples: AsyncStream<TrafficSampleEvent>
    public nonisolated let pendingAlerts: AsyncStream<PendingAlert>

    private let status: AsyncStream<FilterStatus>.Continuation
    private let events: AsyncStream<ConnectionEvent>.Continuation
    private let traffic: AsyncStream<TrafficSampleEvent>.Continuation
    private let alerts: AsyncStream<PendingAlert>.Continuation
    private let resolver: AppIdentityResolver
    private let interfaces = InterfaceResolver()

    private var nettop: Process?
    private var reading: Task<Void, Never>?
    private(set) var generation = 0
    private var isRunning = false
    private var nextRestart: Duration = .seconds(1)

    private var ledger = NettopLedger()
    private var applications: [Int32: String] = [:]

    private var looksUpNames = false
    private var names: [String: String?] = [:]
    private var asking: Set<String> = []
    private static let mostNames = 10_000
    private static let mostWaits = 3

    private var configuration: FilterConfiguration?
    private var engine: RuleEngine?
    private let countryLookup: (@Sendable (String) -> String?)?
    private var engineNeedsBuilding = false
    private var builtAgainAfter = Date.distantPast
    private static let retrySeconds: TimeInterval = 60

    public init(resolver: AppIdentityResolver = AppIdentityResolver(), countryLookup: (@Sendable (String) -> String?)? = nil) {
        (self.resolver, self.countryLookup) = (resolver, countryLookup)
        (statusStream, status) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(8))
        (connectionEvents, events) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (trafficSamples, traffic) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(20_000))
        (pendingAlerts, alerts) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(64))
    }

    public func setReverseDNS(_ enabled: Bool) { looksUpNames = enabled }

    public func start() async {
        guard !isRunning else { return }
        isRunning = true
        launch()
    }

    public func stop() async {
        isRunning = false
        generation += 1
        reading?.cancel()
        reading = nil
        if let nettop, nettop.isRunning { nettop.terminate() }
        nettop = nil
        let now = Date()
        for id in ledger.openConnections { events.yield(.closed(id: id, at: now)) }
        ledger.reset()
        applications.removeAll()
        engine = nil
        engineNeedsBuilding = configuration != nil
    }

    public func apply(configuration: FilterConfiguration) async {
        self.configuration = configuration
        (engineNeedsBuilding, builtAgainAfter) = (true, .distantPast)
    }

    public func setEnabled(_ enabled: Bool) async { if isRunning { status.yield(.monitoringOnly) } }

    public func resolve(alert: PendingAlert, decision: AlertDecision) async {}

    private func currentEngine() -> RuleEngine? {
        if engineNeedsBuilding, let configuration, Date() >= builtAgainAfter {
            let next = RuleEngine(configuration, reusing: engine, countryLookup: countryLookup)
            if !next.isRefused || engine == nil { engine = next }
            engineNeedsBuilding = next.isRefused
            builtAgainAfter = next.isRefused ? Date().addingTimeInterval(Self.retrySeconds) : .distantPast
        }
        return engine
    }


    static func nettopProcess() -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/nettop")
        process.arguments = NettopParser.arguments
        process.standardError = FileHandle.nullDevice
        process.standardInput = Pipe()
        return process
    }

    private func launch() {
        let process = Self.nettopProcess()
        let output = Pipe()
        process.standardOutput = output
        do {
            try process.run()
        } catch {
            status.yield(.unavailable(reason: stored("Cannot run nettop: \(error.localizedDescription)")))
            restartLater()
            return
        }
        generation += 1
        let launched = generation
        nettop = process
        status.yield(.monitoringOnly)
        let lines = output.fileHandleForReading.bytes.lines
        reading = Task { [weak self] in
            var sample: [NettopParser.Line] = []
            do {
                for try await text in lines {
                    switch NettopParser.parse(line: text) {
                    case nil: continue
                    case .header?:
                        if !sample.isEmpty { await self?.ingest(NettopParser.group(sample), from: launched) }
                        sample.removeAll(keepingCapacity: true)
                    case let line?: sample.append(line)
                    }
                }
            } catch {}
            await self?.nettopEnded(generation: launched)
        }
    }

    func nettopEnded(generation launched: Int) {
        guard isRunning, launched == generation else { return }
        nettop = nil
        status.yield(.unavailable(reason: stored("The system network monitor stopped; restarting")))
        restartLater()
    }

    private func restartLater() {
        let delay = nextRestart
        nextRestart = min(nextRestart * 2, .seconds(30))
        Task { [weak self] in
            try? await Task.sleep(for: delay)
            await self?.relaunch()
        }
    }

    private func relaunch() {
        guard isRunning, nettop == nil else { return }
        ledger.countFromHere()
        launch()
    }

    var nettopProcessID: Int32? { nettop.flatMap { $0.isRunning ? $0.processIdentifier : nil } }


    private func ingest(_ processes: [ProcessSample], from launched: Int) {
        guard isRunning, launched == generation else { return }
        ingest(processes)
    }

    func ingest(_ processes: [ProcessSample]) {
        let now = Date()
        nextRestart = .seconds(1)
        var shown: Set<String> = []
        var seen: [Int32: String] = [:]
        var moved: [String: TrafficSampleEvent] = [:]
        for process in processes {
            let app = resolver.identity(pid: process.pid, fallbackName: process.name)
            seen[process.pid] = app.id
            let listening = Set(process.sockets.filter(\.isListening).compactMap(\.localPort))
            for socket in NettopLedger.merged(process.sockets) {
                let key = "\(process.pid)|\(socket.key)"
                shown.insert(key)
                var (entry, isNew) = ledger.entry(key, for: socket)
                if entry.connectionID == nil, let remote = Self.remote(of: socket) {
                    if shouldWaitForName(of: remote.ip, entry) {
                        ledger.wait(key, entry)
                        continue
                    }
                    let connection = open(socket, to: remote, by: app, pid: process.pid, incoming: listening, at: now)
                    ledger.attach(connection.id, to: &entry)
                    if !entry.predatesWatching { askIfUnsettled(connection, at: now) }
                }
                let bytes = ledger.count(key, entry, socket: socket, isNew: isNew)
                guard bytes.in > 0 || bytes.out > 0 else { continue }
                if socket.interface != "lo0" {
                    let sum = moved[app.id]
                    moved[app.id] = TrafficSampleEvent(app: app, at: now, bytesIn: (sum?.bytesIn ?? 0) + bytes.in,
                                                       bytesOut: (sum?.bytesOut ?? 0) + bytes.out)
                }
                if let id = entry.connectionID { events.yield(.traffic(id: id, bytesSent: bytes.out, bytesReceived: bytes.in, at: now)) }
            }
        }
        for id in ledger.endSample(keeping: shown) { events.yield(.closed(id: id, at: now)) }
        reportEndedApplications(seen: seen, at: now)
        for sample in moved.values { traffic.yield(sample) }
    }

    private func reportEndedApplications(seen: [Int32: String], at now: Date) {
        var current = seen
        for (pid, app) in applications where current[pid] == nil {
            if AppIdentityResolver.isRunning(pid: pid) {
                current[pid] = app
            } else if !current.values.contains(app) {
                events.yield(.appTerminated(appID: app, at: now))
            }
        }
        applications = current
    }

    private func shouldWaitForName(of ip: String, _ entry: NettopLedger.Entry) -> Bool {
        guard looksUpNames, names[ip] == nil, entry.waits < Self.mostWaits, IPAddress(ip)?.isLocalNetwork != true else { return false }
        lookUpName(of: ip)
        return true
    }

    private func open(_ socket: SocketSample, to remote: (ip: String, port: UInt16), by app: AppIdentity, pid: Int32,
                      incoming listening: Set<UInt16>, at now: Date) -> Connection {
        let transport: TransportProtocol = socket.isTCP ? .tcp : remote.port == 443 ? .quic : .udp
        let endpoint = Endpoint(host: names[remote.ip] ?? nil, ip: remote.ip, port: remote.port, transport: transport,
                                onLocalSubnet: interfaces.isOnLocalSubnet(remote.ip), localPort: socket.localPort,
                                onLink: interfaces.isOnLinkSubnet(remote.ip), onBroadcast: interfaces.isSubnetBroadcast(remote.ip))
        let accepted = socket.isTCP && socket.localPort.map(listening.contains) == true
        let connection = Connection(app: app, endpoint: endpoint, direction: accepted ? .incoming : .outgoing,
                                    interface: interfaces.interface(named: socket.interface), state: socket.isTCP ? .established : .datagram,
                                    firstSeen: now, establishedAt: socket.isTCP ? now : nil, isLive: true, pid: pid,
                                    verdict: Verdict(action: .allow, source: .filterDisabled, reason: stored("Monitoring only: this connection was not filtered")))
        events.yield(.opened(connection))
        return connection
    }

    private func askIfUnsettled(_ connection: Connection, at now: Date) {
        guard let engine = currentEngine(), Self.shouldAsk(connection, engine: engine, now: now) else { return }
        alerts.yield(PendingAlert(app: connection.app, endpoint: connection.endpoint, direction: connection.direction,
                                  interface: connection.interface, pid: connection.pid))
    }

    static func shouldAsk(_ connection: Connection, engine: RuleEngine, now: Date) -> Bool {
        let request = ConnectionRequest(app: connection.app, endpoint: connection.endpoint, direction: connection.direction,
                                        interface: connection.interface)
        return engine.evaluate(request, now: now).action == .ask && !engine.hasNamedServerRule(for: connection.app, now: now)
    }

    static func remote(of socket: SocketSample) -> (ip: String, port: UInt16)? {
        guard !socket.isListening, socket.interface != "lo0", let text = socket.remoteAddress, let port = socket.remotePort,
              port != 0, let address = IPAddress(text) else { return nil }
        let isNowhere = address.isIPv4 ? address.bytes[0] == 0 || address.bytes[0] == 127 : address.bytes.dropLast().allSatisfy { $0 == 0 }
        return isNowhere ? nil : (address.description, port)
    }


    private func lookUpName(of ip: String) {
        guard asking.insert(ip).inserted else { return }
        Task.detached(priority: .utility) { [weak self] in
            switch await ReverseDNS.lookupUnlessBusy(ip: ip) {
            case .answered(let name): await self?.named(ip, name)
            case .busy: await self?.notAsked(ip)
            }
        }
    }

    private func notAsked(_ ip: String) { asking.remove(ip) }

    private func named(_ ip: String, _ name: String?) {
        asking.remove(ip)
        if names.count > Self.mostNames { names.removeAll(keepingCapacity: true) }
        names[ip] = .some(name)
    }
}
