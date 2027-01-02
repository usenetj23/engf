import Foundation
import Testing

@Suite("Source of the content filter") struct ProviderSourceTests {
    private static func lines() throws -> [String] {
        let file = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("Extension/ENGFFilter/FilterDataProvider.swift")
        return try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n")
    }

    private static func code(_ lines: some Sequence<String>) -> [String] {
        lines.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && !$0.hasPrefix("//") }
    }

    @Test func otherRulesAreMarkedAndFlowsEndInOnePlace() throws {
        let lines = try Self.lines().map { $0.trimmingCharacters(in: .whitespaces) }
        let engine = try #require(lines.firstIndex { $0.hasPrefix("private var engine = RuleEngine(") })
        #expect(lines[engine...(engine + 3)].contains("openFlows.rulesChanged()"))
        #expect(lines.count { $0.contains("using: .drop(), for: .any") } == 1)
    }

    @Test func managedSettingsFilterWhateverTheSwitchSays() throws {
        #expect(try Self.lines().contains("    private var isSwitchedOn: Bool { enabled || managed.inForce?.enforces == true }"))
    }

    @Test func aNewServerIsRememberedByEveryName() throws {
        #expect(try Self.lines().contains(#"    private static func newServerKey(_ seen: SeenRequest) -> String { ([seen.app.path] + serverNames(of: seen)).joined(separator: "|") }"#))
    }

    @Test func datagramsAreToldByWhatCarriesThem() throws {
        #expect(try !Self.lines().contains { $0.contains("transport == .udp") || $0.contains("transport != .udp") })
    }

    @Test func nothingPassesByAnotherWay() throws {
        let passing = [".allow()", "filterDataVerdict(", "DataVerdict(passBytes", ".pause()", "resumeFlow(", ".resumeFlow"]
        let found = Self.code(try Self.lines()).filter { line in passing.contains { line.contains($0) } }
        #expect(found == Self.waysOut.components(separatedBy: "\n"))
    }

    @Test(arguments: functions) func whatRefusesAnEndedFlowIsAsItWasProven(function: String) throws {
        let lines = try Self.lines(), code = Self.code(function.components(separatedBy: "\n"))
        let start = try #require(lines.firstIndex { $0.trimmingCharacters(in: .whitespaces) == code[0] }, "\(code[0])")
        let end = try #require(lines[start...].firstIndex(of: "    }"))
        #expect(Self.code(lines[start...end]) == code)
    }

    @Test func theAppIsHeard() throws {
        try Self.expect(Self.hooks)
    }

    @Test func theStartIsAsItWasProven() throws {
        try Self.expect(Self.launch)
    }

    private static func expect(_ text: String) throws {
        let code = code(try lines()), wanted = Self.code(text.components(separatedBy: "\n"))
        let start = try #require(code.firstIndex(of: wanted[0]))
        #expect(Array(code[start..<min(code.count, start + wanted.count)]) == wanted)
    }

    private static let waysOut = #"""
        guard let socketFlow = flow as? NEFilterSocketFlow, isFiltering else { return .allow() }
        case .held: return watched(.pause(), alert.id)
        return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: 1,
        return isNamed ? NEFilterDataVerdict(passBytes: Int.max, peekBytes: 0) : .allow()
        case .passAndWatch: return NEFilterDataVerdict(passBytes: count, peekBytes: 1)
        case .passAndReadAll: return NEFilterDataVerdict(passBytes: count, peekBytes: Int.max)
        guard let peek else { return Self.reporting(.allow()) }
        return Self.reporting(.filterDataVerdict(withFilterInbound: peek.inbound > 0, peekInboundBytes: peek.inbound,
        case .pass(let bytes): return NEFilterDataVerdict(passBytes: bytes, peekBytes: 1)
        case .letGo: return .allow()
        case .needs(let needed) where !isDatagram: return NEFilterDataVerdict(passBytes: 0, peekBytes: needed)
        guard readsStream, let (named, _) = readServerName(flow, offset: offset, bytes: bytes) else { return NEFilterDataVerdict(passBytes: 0, peekBytes: needed) }
        case .needs(let more): return NEFilterDataVerdict(passBytes: 0, peekBytes: max(needed, more))
        case .done: return NEFilterDataVerdict(passBytes: 0, peekBytes: needed)
        return finished ? leave(flow) : NEFilterDataVerdict(passBytes: Int.max, peekBytes: 0)
        case .held: return watched(.pause(), alert.id)
        resumeFlow(item.flow, with: item.pausedOnData ? Self.reporting(NEFilterDataVerdict.allow()) : Self.reporting(NEFilterNewFlowVerdict.allow()))
        resumeFlow(item.flow, with: item.pausedOnData ? NEFilterDataVerdict.drop() : NEFilterNewFlowVerdict.drop())
        resumeFlow(item.flow, with: Self.reporting(verdict ?? NEFilterDataVerdict.allow()))
        resumeFlow(item.flow, with: letThrough(item.flow, connection))
        """#

    private static let hooks = #"""
        server.onResolve = { [weak self] id, allow, origin in self?.resolve(id, allow: allow, origin: origin) }
        server.onClientChange = { [weak self] connected in self?.appConnected(connected) }
        server.waitingAlerts = { [weak self] in
        guard let self else { return [] }
        return self.lock.withLock { self.openFlows.allWaiting.map(\.item.alert) }.sorted { $0.createdAt < $1.createdAt }
        }
        """#

    private static let launch = #"""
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
        """#

    static let functions = open + held + configuration + judgement

    private static let open = [
        #"""
        private var isFiltering: Bool {
            lock.withLock { isSwitchedOn && engine.configuration.filterEnabled }
        }
        """#,
        #"""
        private static func isDNSLookup(_ flow: NEFilterSocketFlow, _ connection: Connection) -> Bool {
            DNSLookupFlow.isLookup(udp: flow.socketProtocol == IPPROTO_UDP, port: connection.endpoint.port, direction: connection.direction)
        }
        """#,
        #"""
        private func mayJudge(_ judgements: inout Int) -> Bool {
            judgements += 1
            if judgements == 11 { log.error("a flow was judged 10 times, and other rules came into force each time") }
            guard judgements > FilterLimits.judgements else { return true }
            log.fault("a flow was refused: other rules came into force each of the \(FilterLimits.judgements, privacy: .public) times it was judged")
            return false
        }
        """#,
        #"""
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
        """#,
        #"""
        private func mayPass(_ flow: NEFilterFlow) -> Bool {
            lock.withLock { openFlows.mayPass(flow.identifier) }
        }
        """#,
        #"""
        private func waitForData(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
            let isClosed = lock.withLock { openFlows.postpone(flow.identifier) }
            guard !isClosed else {
                return .drop()
            }
            return Self.reporting(.filterDataVerdict(withFilterInbound: true, peekInboundBytes: 1,
                                                     filterOutbound: true, peekOutboundBytes: 1))
        }
        """#,
        #"""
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
        """#,
        #"""
        private func rest(of flow: NEFilterFlow) -> FlowRest {
            let id = flow.identifier
            let rest = lock.withLock { openFlows.rest(id, relays: false) }
            guard rest == .drop, TransparentProxyProvider.relays(filterFlow: id) else { return rest }
            return lock.withLock { openFlows.rest(id, relays: true) }
        }
        """#,
        #"""
        private func restVerdict(_ flow: NEFilterFlow, count: Int) -> NEFilterDataVerdict {
            restVerdict(rest(of: flow), flow, count: count)
        }
        """#,
        #"""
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
        """#,
        #"""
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
        """#,
        #"""
        private func letThrough(_ flow: NEFilterSocketFlow, _ connection: Connection) -> NEFilterNewFlowVerdict {
            let peek = startReading(flow, connection)
            guard mayPass(flow) else {
                return .drop()
            }
            guard let peek else { return Self.reporting(.allow()) }
            return Self.reporting(.filterDataVerdict(withFilterInbound: peek.inbound > 0, peekInboundBytes: peek.inbound,
                                                     filterOutbound: true, peekOutboundBytes: peek.outbound))
        }
        """#,
        #"""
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
        """#,
        #"""
        private func passCounting(_ flow: NEFilterFlow, offset: Int, count: Int, outbound: Bool) -> NEFilterDataVerdict {
            verdict(lock.withLock {
                openFlows.pass(flow.identifier, offset: offset, count: count, outbound: outbound, now: ProcessInfo.processInfo.systemUptime)
            }, for: flow)
        }
        """#,
        #"""
        private func verdict(_ step: OpenFlows<Open, Held>.Step, for flow: NEFilterFlow) -> NEFilterDataVerdict {
            switch step {
            case .pass(let bytes): return NEFilterDataVerdict(passBytes: bytes, peekBytes: 1)
            case .letGo: return .allow()
            case .drop: return .drop()
            }
        }
        """#,
        #"""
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
        """#,
        #"""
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
        """#,
        #"""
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
        """#,
        #"""
        private func beginInspecting(_ flow: NEFilterFlow, readsName: Bool) -> Bool {
            guard shouldInspect(flow) else { return false }
            return lock.withLock {
                guard openFlows.inspect(flow.identifier, readsName: readsName) else { return false }
                return true
            }
        }
        """#,
        #"""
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
        """#,
        #"""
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
        """#,
        #"""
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
        """#,
        #"""
        private func forgetDropped(_ flow: NEFilterFlow, hadData: Bool) -> String? {
            lock.withLock {
                let ended = openFlows.drop(flow.identifier, hadData: hadData)
                return ended?.connection.id
            }
        }
        """#,
        #"""
        private func end(_ id: UUID, _ flow: NEFilterSocketFlow) {
            noteCut(id)
            update(flow, using: .drop(), for: .any)
        }
        """#,
        #"""
        private func noteCut(_ id: UUID) {
            lock.withLock {
                guard let ended = openFlows.cut(id)?.connection.id else { return }
                IPCServer.shared.send(.closed(id: ended, at: Date()))
            }
        }
        """#,
        #"""
        private func track(_ flow: NEFilterSocketFlow, _ connection: Connection) -> OpenFlows<Open, Held>.Opening {
            let (opening, early) = lock.withLock { open(flow, connection, heldFor: nil) }
            if let early {
                IPCServer.shared.send(.routed(id: connection.id, outcome: early))
            }
            return opening
        }
        """#,
        #"""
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
        """#,
        #"""
        private func resume(_ item: Held, _ connection: Connection) {
            if item.pausedOnData {
                let verdict = item.firstData.map { readFirstData(item.flow, connection, offset: $0.offset, bytes: $0.bytes, outbound: $0.outbound) }
                resumeFlow(item.flow, with: Self.reporting(verdict ?? NEFilterDataVerdict.allow()))
            } else {
                resumeFlow(item.flow, with: letThrough(item.flow, connection))
            }
        }
        """#,
        #"""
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
        """#,
        #"""
        static func takeVPNAdmission(_ id: UUID) -> Bool {
            guard let provider = active.withLockUnchecked({ $0 }) else { return false }
            return provider.lock.withLock { provider.openFlows.proxyTakes(id) }
        }
        """#,
        #"""
        static func declineUnlessAdmitted(_ id: UUID) -> Bool {
            guard let provider = active.withLockUnchecked({ $0 }) else { return false }
            return provider.lock.withLock { provider.openFlows.proxyDeclines(id, clock: AdmissionClock.now) }
        }
        """#,
        #"""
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
        """#,
        #"""
        private func watchAdmissions() {
            guard admissionTimer == nil else { return }
            let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
            timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(200))
            timer.setEventHandler { [weak self] in self?.dropUntakenAdmissions() }
            admissionTimer = timer
            timer.resume()
        }
        """#,
        #"""
        private func reconsider(_ item: Held, in engine: RuleEngine, now: Date) -> Verdict {
            let id = item.flow.identifier
            let (chosen, verdict) = routedVerdict(item.seen, flow: item.flow, in: engine, now: now, heldAlert: item.alert.id)
            if chosen.vpnRule == nil { lock.withLock { if openFlows.waiting(item.alert.id) != nil { openFlows.forgetAdmission(id) } } }
            if item.alert.suspicion != nil, verdict.action == .allow { return item.connection.verdict }
            guard verdict.action == .allow, chosen.vpnRule == nil, killSwitchHolds(item, in: engine, now: now) else { return verdict }
            return Verdict(action: .deny, source: verdict.source, reason: "Blocked: its route is unavailable")
        }
        """#,
        #"""
        private func killSwitchHolds(_ item: Held, in engine: RuleEngine, now: Date) -> Bool {
            let id = item.flow.identifier
            guard engine.hasKillSwitchRoutes, TransparentProxyProvider.isRunning, !TransparentProxyProvider.relays(filterFlow: id),
                  !lock.withLock({ openFlows.awaitsProxy(id) }) else { return false }
            let vpn = TransparentProxyProvider.vpnRouting()
            let request = ConnectionRequest(app: item.seen.app, endpoint: item.seen.endpoint, direction: item.seen.direction, interface: item.seen.interface)
            let holds = RoutingTable.shouldEndUnrelayed(request, alternativeHost: item.seen.evidence, in: engine, now: now, vpn: vpn)
            return holds
        }
        """#,
        #"""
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
        """#,
        #"""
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
        """#,
        #"""
        private func cutOpenFlows(new: RuleEngine, old: RuleEngine) {
            let now = Date()
            cutOpenFlows { OpenFlowCut.applies(to: $0, new: new, old: old, now: now) }
        }
        """#,
        #"""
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
        """#,
        #"""
        static func proxyStartedIntercepting() {
            guard let provider = active.withLockUnchecked({ $0 }) else { return }
            let current = provider.lock.withLock { provider.engine }
            provider.cutUnroutedFlows(current)
        }
        """#
    ]
}
