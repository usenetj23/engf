import Foundation
@testable import ENGFCore

final class PortedFilter: ReferenceFilter {
    let flows: OpenFlows<FlowNumber, Held>
    static let notes: Set<FlowRecorder.Kind> = [.kept, .proxyRuns, .unguarded, .reconsidered, .relays, .unrelayed]

    override init(_ rules: FilterRules = FilterRules(), limits: Limits = Limits(), facts: @escaping (FlowNumber) -> FlowFacts) {
        flows = OpenFlows(capacity: limits.tracked, closedLimit: limits.closed, routeLimit: limits.routeNotes,
                          inspected: limits.inspected, queries: limits.queries, held: limits.held, remembered: limits.remembered)
        super.init(rules, limits: limits, facts: facts)
    }

    override var engine: FilterRules {
        didSet { if isOnlyLater { isOnlyLater = false } else { flows.rulesChanged() } }
    }
    private var isOnlyLater = false
    override var tracked: Set<FlowNumber> { get { Set(flows.all.map(\.item)) } set {} }
    override var openFlows: Set<FlowNumber> { get { tracked } set {} }
    override var counted: Set<FlowNumber> { seen.filter { flows.counts(Self.key($0), outbound: true) || flows.counts(Self.key($0), outbound: false) } }

    override var known: [String: Set<FlowNumber>] {
        func read(_ reader: FlowReaders) -> Set<FlowNumber> { seen.filter { flows.readers(of: Self.key($0)).contains(reader) } }
        return ["tracked": tracked, "open": tracked, "sniffing": read(.named), "inspecting": read(.inspected), "lingering": read(.lingers), "dropping": read(.late),
                "undecided": read(.waits), "judging": read(.judged), "lookups": read(.lookup), "held": heldFlows, "ledger": counted,
                "admitted": seen.filter { flows.awaitsProxy(Self.key($0)) }]
    }

    override var isNew: Bool { true }

    var filled: [String] { known.filter { !$0.value.isEmpty }.keys.sorted() }

    private func isOpen(_ flow: FlowNumber) -> Bool { flows.isOpen(Self.key(flow)) }


    override func rulesToJudge(_ flow: FlowNumber) -> FilterRules {
        flows.judge(Self.key(flow))
        return engine
    }

    override func isReply(_ f: FlowFacts) -> Bool { flows.isReply(.init(pid: f.pid, ip: Self.address(f.peer), port: UInt16(f.port)), at: date) }

    override func newVerdict(_ flow: FlowNumber) -> FlowVerdict {
        guard isFiltering else { return .allow }
        guard facts(flow).hasAddress else { return waitForData(flow) }
        var judgements = 0
        while true {
            guard mayJudge(&judgements) else {
                forgetDropped(flow, hadData: false)
                return .drop
            }
            let decision = decide(flow)
            gap(.judged, flow)
            switch decision {
            case .allow:
                let opening = letIn(flow)
                if opening == .stale { continue }
                gap(.tracked, flow)
                return letThrough(flow)
            case .deny(let reason):
                forgetDropped(flow, hadData: false)
                block(flow, reason)
                return .drop
            case .ask(let item):
                if !facts(flow).hasName, facts(flow).isAddressUnspecified { return waitForData(flow) }
                let unanswered: FlowDecision
                switch holding(flow, item) {
                case .held: return .pause
                case .stale: continue
                case .full(let verdict): unanswered = verdict
                }
                guard unanswered.action != .deny else {
                    forgetDropped(flow, hadData: false)
                    block(flow, unanswered.reason)
                    return .drop
                }
                let opening = letIn(flow)
                if opening == .stale { continue }
                return letThrough(flow)
            }
        }
    }

    override func waitForData(_ flow: FlowNumber) -> FlowVerdict {
        note(.waits)
        return flows.postpone(Self.key(flow)) ? .drop : .peek(inbound: 1, outbound: 1)
    }

    private func mayJudge(_ judgements: inout Int) -> Bool {
        judgements += 1
        return judgements <= FilterLimits.judgements
    }

    private func mayPass(_ flow: FlowNumber) -> Bool { flows.mayPass(Self.key(flow)) }

    private func judgeFirstData(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict {
        var judgements = 0
        while true {
            guard mayJudge(&judgements) else {
                forgetDropped(flow, hadData: true)
                return .drop
            }
            let decision = decide(flow)
            gap(.judged, flow)
            switch decision {
            case .allow:
                let opening = letIn(flow)
                if opening == .stale { continue }
                gap(.tracked, flow)
                return readFirstData(flow, offset, count, reading, outbound: outbound)
            case .deny(let reason):
                forgetDropped(flow, hadData: true)
                block(flow, reason)
                return .drop
            case .ask(var item):
                (item.pausedOnData, item.firstData) = (true, (offset, count, reading, outbound))
                let unanswered: FlowDecision
                switch holding(flow, item) {
                case .held: return .pause
                case .stale: continue
                case .full(let verdict): unanswered = verdict
                }
                guard unanswered.action != .deny else {
                    forgetDropped(flow, hadData: true)
                    block(flow, unanswered.reason)
                    return .drop
                }
                let opening = letIn(flow)
                if opening == .stale { continue }
                return readFirstData(flow, offset, count, reading, outbound: outbound)
            }
        }
    }

    private func letIn(_ flow: FlowNumber) -> OpenFlows<FlowNumber, Held>.Opening {
        let (opening, early) = open(flow, isHeld: false)
        if early { send(.routed(connection: facts(flow).connection)) }
        return opening
    }

    private func open(_ flow: FlowNumber, isHeld: Bool) -> (OpenFlows<FlowNumber, Held>.Opening, early: Bool) {
        let id = Self.key(flow), f = facts(flow)
        let peer = isOutgoing(flow) && f.transport != .tcp ? OpenFlows<FlowNumber, Held>.Peer(pid: f.pid, ip: Self.address(f.peer), port: UInt16(f.port)) : nil
        let (opening, gone) = flows.open(id, flow, peer: peer, isHeld: isHeld, now: now, date: date, clock: admissionNow)
        guard opening != .stale else { return (opening, false) }
        if isHeld { release(flow, allowed: true) }
        if opening == .open, flows.awaitsProxy(id) {
            note(.admissionClock, Int(admissionNow * 1_000_000))
            runsAdmissionTimer = true
        }
        for (_, old, tell) in gone {
            noteKept(old)
            if tell { send(.closed(connection: facts(old).connection)) }
        }
        send(.opened(flow))
        note(.tracked, flow, gone.count)
        let early = flows.takeRoute(id) != nil
        if opening == .closed { send(.closed(connection: f.connection)) }
        return (opening, opening == .open && early)
    }


    override func setLate(_ flow: FlowNumber, _ late: Bool) { if !late { flows.clearLate(Self.key(flow)) } }

    override func admit(_ flow: FlowNumber) -> Bool { flows.admit(Self.key(flow), clock: admissionNow) }
    override func awaitsProxy(_ flow: FlowNumber) -> Bool { flows.awaitsProxy(Self.key(flow)) }
    override func forgetAdmission(_ flow: FlowNumber) { flows.forgetAdmission(Self.key(flow)) }
    override func proxyTakes(_ flow: FlowNumber) -> Bool { flows.proxyTakes(Self.key(flow)) }
    override func proxyDeclines(_ flow: FlowNumber) -> Bool { flows.proxyDeclines(Self.key(flow), clock: admissionNow) }
    override func takeOverdue() -> [FlowNumber] { flows.overdue(clock: admissionNow).map(\.item).sorted() }
    override var hasAdmissions: Bool { flows.hasAdmissions }

    override func outboundVerdict(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading) -> FlowVerdict {
        dataVerdict(flow, offset, count, reading, outbound: true)
    }
    override func inboundVerdict(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading) -> FlowVerdict {
        dataVerdict(flow, offset, count, reading, outbound: false)
    }

    private func dataVerdict(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict {
        if flows.counts(Self.key(flow), outbound: outbound), !flows.isCut(Self.key(flow)) { gap(.counted, flow) }
        switch flows.look(Self.key(flow), offset: offset, count: count, outbound: outbound, now: now) {
        case .step(let step): return verdict(step, for: flow)
        case .inspection: return inspect(flow, offset, count, reading, outbound: outbound) ?? rest(flow, count: count)
        case .serverName: return judgeServerName(flow, offset, count, reading) ?? rest(flow, count: count)
        case .judgement: return judgeFirstData(flow, offset, count, reading, outbound: outbound)
        case .lookup: return readLookup(flow, count, reading, outbound: outbound)
        case .rest: return rest(flow, count: count)
        }
    }

    private func rest(_ flow: FlowNumber, count: Int) -> FlowVerdict { verdict(rest(of: flow), flow, count: count) }

    private func rest(of flow: FlowNumber) -> FlowRest {
        let id = Self.key(flow)
        note(.relays, flow, relayed.contains(flow).number)
        let rest = flows.rest(id, relays: false)
        guard rest == .drop, relayed.contains(flow) else { return rest }
        return flows.rest(id, relays: true)
    }

    private func verdict(_ rest: FlowRest, _ flow: FlowNumber, count: Int) -> FlowVerdict {
        note(.rest, Int(rest.rawValue))
        switch rest {
        case .allow: return leave(flow)
        case .passAndWatch: return .pass(count, peek: 1)
        case .passAndReadAll: return .pass(count, peek: .max)
        case .refused: return .drop
        case .drop:
            if let ended = forgetDropped(flow, hadData: true) { send(.closed(connection: ended)) }
            return .drop
        }
    }

    override func leave(_ flow: FlowNumber) -> FlowVerdict {
        guard flows.readers(of: Self.key(flow)).contains(.named) else { return .allow }
        note(.rest, 5)
        return .pass(.max, peek: 0)
    }

    private func readLookup(_ flow: FlowNumber, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict {
        let id = Self.key(flow)
        if outbound, case .query(let query, let name) = reading.lookup {
            note(.query, Int(query), name)
            gap(.counted, flow)
            flows.asked(id, DNSQuery(id: query, name: "name \(name)"))
        } else if !outbound, case .answer(let query, let name) = reading.lookup {
            note(.reply, Int(query), name)
            gap(.counted, flow)
            if flows.isAnswer(id, query, name: "name \(name)"), let item = flows[id] {
                let scope = facts(item).isSystemResolver ? nil : facts(item).app
                note(.learnt, name, (scope == nil).number)
                actions.append(.learn(name: name, app: scope))
            }
        }
        return rest(flow, count: count)
    }

    override func letThrough(_ flow: FlowNumber) -> FlowVerdict {
        let verdict = startReading(flow)
        return mayPass(flow) ? verdict : .drop
    }

    private func startReading(_ flow: FlowNumber) -> FlowVerdict {
        let id = Self.key(flow)
        if isDNSLookup(flow) {
            flows.readLookups(id)
            return .peek(inbound: .max, outbound: .max)
        }
        let readsName = shouldReadName(of: flow)
        note(.readsName, readsName.number)
        let counts = facts(flow).transport == .tcp
        if readsName { flows.readName(id) }
        if beginInspecting(flow, readsName: readsName && counts) {
            return .peek(inbound: ProtocolIdentifier.maximumBytes, outbound: readsName && !counts ? .max : ProtocolIdentifier.maximumBytes)
        }
        guard readsName || counts || flows.awaitsProxy(id) else { return .allow }
        if counts { flows.start(id, now: now, outbound: !readsName) }
        return .peek(inbound: counts ? 1 : 0, outbound: !readsName ? 1 : counts ? Self.firstSniffBytes : .max)
    }

    private func readFirstData(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict {
        let verdict: FlowVerdict
        if isDNSLookup(flow) {
            flows.readLookups(Self.key(flow))
            verdict = readLookup(flow, count, reading, outbound: outbound)
        } else {
            if shouldReadName(of: flow) { flows.readName(Self.key(flow)) }
            let isInspected = beginInspecting(flow, readsName: false)
            verdict = (isInspected ? inspect(flow, offset, count, reading, outbound: outbound) : nil)
                ?? (outbound ? judgeServerName(flow, offset, count, reading) : nil) ?? rest(flow, count: count)
        }
        return mayPass(flow) ? verdict : .drop
    }

    override func passCounting(_ flow: FlowNumber, _ offset: Int, _ count: Int, outbound: Bool) -> FlowVerdict {
        gap(.counted, flow)
        return verdict(flows.pass(Self.key(flow), offset: offset, count: count, outbound: outbound, now: now), for: flow)
    }

    private func verdict(_ step: OpenFlows<FlowNumber, Held>.Step, for flow: FlowNumber) -> FlowVerdict {
        note(.counts, step.recorded)
        switch step {
        case .pass(let bytes): return .pass(bytes, peek: 1)
        case .letGo: return .allow
        case .drop: return .drop
        }
    }

    override func readServerName(_ flow: FlowNumber, _ reading: FlowReading) -> NameStep? {
        guard let (_, reader) = flows.nameReader(of: Self.key(flow)) else { return nil }
        gap(.naming, flow)
        var needed: Int?
        switch reading.name {
        case .none: note(.name, 0)
        case .found: note(.name, 1)
        case .needs(let count): note(.name, 2, count); needed = count
        }
        let goesOn = flows.nameWasRead(Self.key(flow), reader, needsMore: needed != nil)
        if case .found = reading.name, let verdict = blockByName(flow) { return .drop(verdict) }
        return goesOn ? needed.map(NameStep.needs) ?? .done : .done
    }

    override func judgeServerName(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading) -> FlowVerdict? {
        guard let step = readServerName(flow, reading) else { return nil }
        let isDatagram = facts(flow).transport == .udp
        switch step {
        case .drop(let verdict): return verdict
        case .needs(let needed) where !isDatagram: return .pass(0, peek: needed)
        case .needs:
            let rest = rest(of: flow)
            return verdict(rest == .refused || rest == .drop ? rest : .passAndReadAll, flow, count: count)
        case .done: return isDatagram ? nil : passCounting(flow, offset, count, outbound: true)
        }
    }

    override func blockByName(_ flow: FlowNumber) -> FlowVerdict? {
        note(.named)
        guard engine.answer(flow, isIncoming: !isOutgoing(flow)).isNameDenied else { return nil }
        note(.nameDenied, facts(flow).connection)
        if let unnamed = forgetDropped(flow, hadData: true) { send(.closed(connection: unnamed)) }
        block(flow, .rules)
        return .drop
    }

    override func beginInspecting(_ flow: FlowNumber, readsName: Bool) -> Bool {
        let mayInspect = facts(flow).transport != .icmp && engine.inspects
        note(.mayInspect, mayInspect.number)
        guard mayInspect, flows.inspect(Self.key(flow), readsName: readsName) else { return false }
        note(.inspects)
        return true
    }

    override func inspect(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict? {
        guard flows.inspection(of: Self.key(flow)) != nil else { return nil }
        let mayDrop = isFiltering && !engine.onlyMonitors && !engine.isPaused
        let step = reading.inspection == .drop && !mayDrop ? .pass : reading.inspection
        switch step {
        case .pass: note(.inspected, 0, reading.isFinished.number)
        case .peek(let count): note(.inspected, 1, reading.isFinished.number, count)
        case .drop: note(.inspected, 2, 1)
        }
        if reading.tells { send(.inspected(connection: facts(flow).connection)) }
        gap(.inspected, flow)
        if step == .drop || reading.isFinished { flows.endInspection(Self.key(flow)) }
        let readsStream = outbound && facts(flow).transport == .tcp
        switch step {
        case .peek(let needed):
            guard readsStream, let named = readServerName(flow, reading) else { return .pass(0, peek: needed) }
            switch named {
            case .drop(let verdict): return verdict
            case .needs(let more): return .pass(0, peek: max(needed, more))
            case .done: return .pass(0, peek: needed)
            }
        case .drop:
            forgetDropped(flow, hadData: true)
            return .drop
        case .pass:
            if readsStream, let verdict = judgeServerName(flow, offset, count, reading) { return verdict }
            if facts(flow).transport == .tcp { return passCounting(flow, offset, count, outbound: outbound) }
            if outbound, let verdict = judgeServerName(flow, offset, count, reading) { return verdict }
            let rest = rest(of: flow)
            if rest != .allow { return verdict(rest, flow, count: count) }
            return reading.isFinished ? leave(flow) : .pass(.max, peek: 0)
        }
    }


    @discardableResult
    private func forgetDropped(_ flow: FlowNumber, hadData: Bool) -> Int? {
        let ended = flows.drop(Self.key(flow), hadData: hadData)
        noteKept(flow)
        return ended.map { facts($0).connection }
    }

    override func end(_ flow: FlowNumber) {
        noteCut(flow)
        update(drop: flow)
        note(.cut, flow)
    }

    override func noteCut(_ flow: FlowNumber) {
        if let ended = flows.cut(Self.key(flow)) { send(.closed(connection: facts(ended).connection)) }
    }

    override func take(report flow: FlowNumber, closing: Bool, totalIn: UInt64, totalOut: UInt64) {
        begin(.report, flow, closing ? 3 : 4, Int(totalIn), Int(totalOut))
        if closing { gap(.counted, flow) }
        guard let added = flows.report(Self.key(flow), totalIn: totalIn, totalOut: totalOut, closing: closing, now: now, date: date) else { return }
        let f = facts(added.item)
        if added.isTraffic { send(.traffic(connection: f.connection, received: added.received, sent: added.sent)) }
        if added.ends { send(.closed(connection: f.connection)) }
        noteKept(flow)
        if added.received > 0 || added.sent > 0 { send(.sample(app: f.app, received: added.received, sent: added.sent)) }
    }

    override func moveOn(to rules: FilterRules) {
        isOnlyLater = true
        super.moveOn(to: rules)
    }

    override func cutOpenFlows(_ rules: FilterRules) {
        _ = flows.lookThrough()
        super.cutOpenFlows(rules)
    }

    override func cutUnroutedFlows(_ rules: FilterRules) {
        if rules.hasRelayRules, isProxyRunning { _ = flows.lookThrough() }
        super.cutUnroutedFlows(rules)
    }

    override func noteRoute(_ flow: FlowNumber) {
        begin(.route, flow)
        guard flows.noteRoute(Self.key(flow), RouteOutcome(kind: .direct, target: "")) != nil else { return }
        gap(.counted, flow)
        send(.routed(connection: facts(flow).connection))
    }


    override func question(_ flow: FlowNumber, _ answer: FilterRules.Answer, in engine: FilterRules) -> FilterRules.Question {
        let f = facts(flow), suspect = suspect(flow, answer), met = Self.met(suspect), hasRead = answer.question == .readSecret
        guard answer.question != .none else { return .none }
        let (reason, tells) = flows.question(.init(suspect: hasRead || answer.question == .changedCode ? (met.program, hasRead) : nil, isLoopback: f.isLoopback,
                                                   isByRule: answer.isByRule, onlyMonitors: engine.onlyMonitors, hasApp: hasClient,
                                                   isNewServer: answer.question == .newServer, host: met.host, server: server(of: f)))
        if hasRead, !f.isLoopback {
            note(.suspect, suspect)
            if tells { send(.suspect(flow)) }
        }
        return switch reason {
        case .signatureInvalid: .changedCode
        case .readSecret: .readSecret
        case .newServer: .newServer
        case nil: .none
        }
    }

    private static func met(_ suspect: Int) -> (program: UUID, host: String) { (key(suspect / 1_000), "host \(suspect % 1_000)") }
    private func server(of f: FlowFacts) -> String { "\(f.app)|\(f.peer)" }
    @discardableResult override func rememberSuspect(_ suspect: Int) -> Bool {
        let met = Self.met(suspect)
        return flows.question(.init(suspect: (met.program, true), isLoopback: false, isByRule: false, onlyMonitors: false, hasApp: false, isNewServer: false,
                                    host: met.host, server: "")).tells
    }
    override func allowServer(of flow: FlowNumber) { flows.allowServer(server(of: facts(flow))) }


    override var held: [FlowNumber: Held] { get { Dictionary(uniqueKeysWithValues: flows.allWaiting.map { (Self.number($0.alert), $0.item) }) } set {} }
    override var heldCount: Int { flows.sizes.held }

    private var isStopped = false

    private enum Holding { case held, stale, full(FlowDecision) }

    private func holding(_ flow: FlowNumber, _ item: Held) -> Holding {
        let requiresAllow = item.question == .none && engine.answer(flow, isIncoming: item.isIncoming).requiresAllow
        let suspect = [.changedCode, .readSecret].contains(item.question) ? Self.key(facts(flow).app) : nil
        note(.clock, Int(now * 1_000_000))
        switch flows.hold(Self.key(flow), of: Self.key(flow), item, now: now, wait: engine.heldSeconds, requiresAllow: requiresAllow, suspect: suspect) {
        case .stale: return .stale
        case .full:
            note(.held, flow, FilterRecording.alert(flow), 0, (engine.allowUnanswered && !requiresAllow).number)
            return .full(FlowDecision(action: engine.allowUnanswered && !requiresAllow ? .allow : .deny, reason: .unanswered))
        case .held:
            runsHeldTimer = true
            note(.held, flow, FilterRecording.alert(flow), 1, 0)
            send(.alert(flow))
            gap(.held, flow)
            return .held
        }
    }

    override func callbackReturned(_ flow: FlowNumber) { if returnsByItself { takeKept(flow) } }
    override func returned(_ flow: FlowNumber) {
        begin(.returned, FilterRecording.alert(flow))
        takeKept(flow)
    }

    private func takeKept(_ flow: FlowNumber) {
        let kept = flows.returned(Self.key(flow))?.kept
        gap(.taken, flow)
        guard !isStopped || kept?.action == .deny else { return letGo(flow) }
        guard let kept else { return }
        finish(flow, kept)
    }

    override func endDueHeld() {
        if runsHeldTimer { for alert in flows.unreturned(now: now) { returned(Self.number(alert)) } }
        super.endDueHeld()
    }
    override func takeDue() -> [(id: UUID, expiry: HeldAlerts.Expiry)] { flows.due(now: now, allowUnanswered: engine.allowUnanswered).map { ($0.alert, $0.expiry) } }
    override func heldForRules() -> [(FlowNumber, Held)] { flows.lookThroughWaiting().map { (Self.number($0.alert), $0.item) }.sorted { $0.0 < $1.0 } }
    override func answer(_ flow: FlowNumber, allow: Bool, origin: AlertDecision.Origin?) -> (HeldAlerts.Answer, isAboutSuspect: Bool) {
        (flows.answer(Self.key(flow), allow: allow, origin: origin) { $0.kept = FlowDecision(action: .deny, reason: .user) }, flows.suspect(of: Self.key(flow)) != nil)
    }
    override func claims(_ flow: FlowNumber) -> Bool { flows.claim(Self.key(flow)) }
    override func appConnected(_ connected: Bool) {
        super.appConnected(connected)
        flows.appConnected(connected, now: now)
    }

    override func stopFilter() {
        actions.append(.tellProxy)
        (runsAdmissionTimer, runsHeldTimer, isStopped) = (false, false, true)
        for flow in held.keys.sorted() { letGo(flow) }
    }

    private func letGo(_ flow: FlowNumber) {
        guard let item = flows.end(Self.key(flow), keep: { if $0.kept?.action != .deny { $0.kept = FlowDecision(action: .allow) } }) else { return }
        if let kept = item.kept, kept.action == .deny { return refuse(flow, item, kept) }
        flows.release(Self.key(flow))
        actions.append(.resume(flow, .allow))
    }

    override func finish(_ flow: FlowNumber, _ verdict: FlowDecision) {
        guard let item = flows.end(Self.key(flow), keep: { $0.kept = verdict }) else { return }
        let isByUser = verdict.reason == .user
        var verdict = verdict, judgements = 0
        while true {
            if verdict.action != .deny, killSwitchHolds(flow, item, in: engine) { verdict = FlowDecision(action: .deny, reason: .routeDown) }
            gap(.finishing, flow)
            guard held[flow] != nil else { return }
            guard verdict.action != .deny else { return refuse(flow, item, verdict) }
            let (opening, early) = open(flow, isHeld: true)
            guard opening == .stale else {
                if early { send(.routed(connection: facts(flow).connection)) }
                gap(.tracked, flow)
                resume(flow, item)
                return
            }
            guard mayJudge(&judgements) else {
                verdict = FlowDecision(action: .deny, reason: .rules)
                continue
            }
            let (decided, allow, _) = settle(flow, item, allowing: true, in: rulesToJudge(flow))
            if let decided, decided.action == .deny {
                verdict = decided
            } else if decided == nil, !allow, !isByUser {
                verdict = FlowDecision(action: .deny, reason: .onlyUser)
            }
        }
    }

    private func refuse(_ flow: FlowNumber, _ item: Held, _ verdict: FlowDecision) {
        release(flow, allowed: false)
        gap(.released, flow)
        forgetDropped(flow, hadData: item.pausedOnData)
        block(flow, verdict.reason)
        note(.resume, FlowRecorder.dropped)
        actions.append(.resume(flow, .drop))
    }

    private func release(_ flow: FlowNumber, allowed: Bool) {
        flows.release(Self.key(flow))
        note(.finished, flow, allowed.number)
        send(.alertClosed(flow))
    }

    private func resume(_ flow: FlowNumber, _ item: Held) {
        if item.pausedOnData {
            let verdict = item.firstData.map { readFirstData(flow, $0.offset, $0.count, $0.reading, outbound: $0.outbound) }
            note(.resume)
            actions.append(.resume(flow, verdict ?? .allow))
        } else {
            note(.resume)
            let verdict = letThrough(flow)
            note(verdict)
            actions.append(.resume(flow, verdict))
        }
    }
}
