import Foundation
@testable import ENGFCore


class ReferenceFilter {
    enum Gap: Hashable, CaseIterable {
        case judging, judged, tracked, held, returning, returned, taken, decided, inspected, naming, counted, due, answered, settled, finishing, released, cutting, overdue
    }

    struct Limits {
        var held = FilterLimits.heldFlows, inspected = FilterLimits.inspectedFlows, routeNotes = FilterLimits.routeNotes
        var closed = FilterLimits.closedFlows, tracked = FilterLimits.trackedFlows, queries = FilterLimits.queriesPerFlow
        var remembered = FilterLimits.captureAccessDedup
    }

    struct Held {
        var pausedOnData: Bool
        var asked: FlowDecision
        var answer: FilterRules.Answer
        var isIncoming: Bool
        var isAboutProgram: Bool
        var question: FilterRules.Question
        var firstData: (offset: Int, count: Int, reading: FlowReading, outbound: Bool)?
        var kept: FlowDecision?
    }

    struct Lookups {
        var scope: Int?
        var queries: [UInt16: Int] = [:]
    }

    var actions: [FilterAction] = []
    var during: ((ReferenceFilter, Gap) -> Void)?
    var reachedGap = false
    var now: TimeInterval = 1_000
    var admissionLead: TimeInterval = 0
    var admissionNow: TimeInterval { now + admissionLead }
    let limits: Limits
    let facts: (FlowNumber) -> FlowFacts

    var isNew: Bool { false }

    var hasClient = false
    var isProxyRunning = false
    var relayed: Set<FlowNumber> = []

    var engine: FilterRules
    var enabled = true
    var held: [FlowNumber: Held] = [:]
    let heldAlerts: ReferenceHeldAlerts
    var runsHeldTimer = false
    var reportedSuspects: Set<Int> = []
    var allowedNewServers: Set<[Int]> = []
    var tracked: Set<FlowNumber> = []
    var routeNotes: Set<FlowNumber> = []
    var openFlows: Set<FlowNumber> = []
    var sniffing: [FlowNumber: Int] = [:]
    static let maxSniffReads = 32
    static let firstSniffBytes = 5
    var inspecting: [FlowNumber: Bool] = [:]
    var lingering: Set<FlowNumber> = []
    var dropping: Set<FlowNumber> = []
    let ledger: ReferenceFlowLedger
    var recentlyClosed: Set<FlowNumber> = []
    var lastClosedPrune: TimeInterval = -.infinity
    var undecided: Set<FlowNumber> = []
    var judging: Set<FlowNumber> = []
    var isCorrected = false
    private var ending: Set<FlowNumber> = []
    func claims(_ flow: FlowNumber) -> Bool { ends(flow) }
    private func ends(_ flow: FlowNumber) -> Bool { !isCorrected || ending.insert(flow).inserted }
    var droppedWithData: Set<FlowNumber> = []
    private func isRefused(_ flow: FlowNumber) -> Bool { isCorrected && (droppedWithData.contains(flow) || flowTable.isToldClosed(flow)) }
    var vpnAdmissions = ReferenceVPNAdmissions()
    var runsAdmissionTimer = false
    var lookups: [FlowNumber: Lookups] = [:]
    let flowTable: ReferenceFlowTable
    var udpPeers = ReferenceUDPPeers()

    var judgedOutgoing: Set<FlowNumber> = []

    func admit(_ flow: FlowNumber) -> Bool { vpnAdmissions.takeDecline(Self.key(flow)) ? false : vpnAdmissions.admit(Self.key(flow), at: admissionNow) }
    func awaitsProxy(_ flow: FlowNumber) -> Bool { vpnAdmissions.isAdmitted(Self.key(flow)) }
    func forgetAdmission(_ flow: FlowNumber) { vpnAdmissions.forget(Self.key(flow)) }
    func proxyTakes(_ flow: FlowNumber) -> Bool { vpnAdmissions.take(Self.key(flow)) }
    func proxyDeclines(_ flow: FlowNumber) -> Bool {
        if vpnAdmissions.take(Self.key(flow)) { return true }
        vpnAdmissions.noteDeclined(Self.key(flow), at: admissionNow)
        return false
    }
    func takeOverdue() -> [FlowNumber] {
        let late = vpnAdmissions.overdue(at: admissionNow).map(Self.number).sorted().filter { openFlows.contains($0) }
        for flow in late { setLate(flow, true) }
        return late
    }
    var hasAdmissions: Bool { !vpnAdmissions.isEmpty }

    init(_ rules: FilterRules = FilterRules(), limits: Limits = Limits(), facts: @escaping (FlowNumber) -> FlowFacts) {
        (engine, self.limits, self.facts) = (rules, limits, facts)
        heldAlerts = ReferenceHeldAlerts(capacity: limits.held)
        ledger = ReferenceFlowLedger(closedLimit: limits.closed)
        flowTable = ReferenceFlowTable(capacity: limits.tracked)
    }

    var recorded: [FilterRecording.Line]?
    var seen: Set<FlowNumber> = []

    static func key(_ flow: FlowNumber) -> UUID { UUID(high: 0, low: UInt64(flow)) }
    static func number(_ id: UUID) -> FlowNumber { FlowNumber(id.halves.low) }
    var date: Date { Date(timeIntervalSinceReferenceDate: now) }

    func gap(_ gap: Gap, _: FlowNumber) { during?(self, gap) }
    func send(_ message: FilterAction.Message) {
        actions.append(.tell(message))
        note(.tell, values(message))
    }
    func block(_ flow: FlowNumber, _ reason: FilterReason) { send(.blocked(flow, reason)) }
    func tellProxy() {
        actions.append(.tellProxy)
        note(.proxyTold)
    }
    func update(drop flow: FlowNumber) { actions.append(.end(flow)) }


    enum Decision {
        case allow, deny(FilterReason), ask(Held)
    }

    @discardableResult
    func handleNewFlow(_ flow: FlowNumber) -> FlowVerdict {
        begin(.open, flow, isFiltering.number, isProxyRunning.number, hasClient.number)
        seen.insert(flow)
        let verdict = newVerdict(flow)
        note(verdict)
        returns(flow, verdict)
        return verdict
    }

    private func returns(_ flow: FlowNumber, _ verdict: FlowVerdict) {
        if verdict == .pause { gap(.returning, flow) }
        actions.append(.verdict(flow, verdict))
        guard verdict == .pause else { return }
        gap(.returned, flow)
        callbackReturned(flow)
    }

    func newVerdict(_ flow: FlowNumber) -> FlowVerdict {
        guard isFiltering else { return .allow }
        guard facts(flow).hasAddress else { return waitForData(flow) }
        let decision = decide(flow)
        gap(.judged, flow)
        switch decision {
        case .allow:
            track(flow)
            gap(.tracked, flow)
            guard isDNSLookup(flow) else { return letThrough(flow) }
            startInspectingLookups(of: flow)
            return .peek(inbound: .max, outbound: .max)
        case .deny(let reason):
            block(flow, reason)
            return .drop
        case .ask(let item):
            if !facts(flow).hasName, facts(flow).isAddressUnspecified { return waitForData(flow) }
            guard let unanswered = hold(flow, item) else { return .pause }
            guard unanswered.action != .deny else {
                block(flow, unanswered.reason)
                return .drop
            }
            track(flow)
            return letThrough(flow)
        }
    }

    func waitForData(_ flow: FlowNumber) -> FlowVerdict {
        note(.waits)
        undecided.insert(flow)
        return .peek(inbound: 1, outbound: 1)
    }


    @discardableResult
    func handleData(_ flow: FlowNumber, outbound: Bool, offset: Int, count: Int, _ reading: FlowReading = FlowReading()) -> FlowVerdict {
        begin(outbound ? .outbound : .inbound, flow, offset, count)
        if isRefused(flow) { note(.counts, -2) }
        if !isRefused(flow), judging.contains(flow) {
            note(.counts, count)
            actions.append(.verdict(flow, .pass(count, peek: 1)))
            return .pass(count, peek: 1)
        }
        let verdict = isRefused(flow) ? .drop : outbound ? outboundVerdict(flow, offset, count, reading) : inboundVerdict(flow, offset, count, reading)
        if verdict == .drop, !flowTable.isToldClosed(flow) { droppedWithData.insert(flow) }
        if verdict == .drop, isCorrected { vpnAdmissions.forget(Self.key(flow)) }
        returns(flow, verdict)
        return verdict
    }

    func restVerdict(_ flow: FlowNumber, count: Int) -> FlowVerdict { restVerdict(restPlan(flow), flow, count: count) }

    func restPlan(_ flow: FlowNumber) -> ReferenceDataPathPlan {
        let (lookup, awaitsProxy, late) = (lookups[flow] != nil, vpnAdmissions.isAdmitted(Self.key(flow)), dropping.contains(flow))
        note(.relays, flow, relayed.contains(flow).number)
        return ReferenceDataPathPlan.rest(lookup: lookup, awaitsProxy: awaitsProxy, overdue: late && !relayed.contains(flow))
    }

    func restVerdict(_ plan: ReferenceDataPathPlan, _ flow: FlowNumber, count: Int) -> FlowVerdict {
        if isRefused(flow) { return .drop }
        note(.rest, plan.rawValue)
        switch plan {
        case .allow: return leave(flow)
        case .passAndWatch: return .pass(count, peek: 1)
        case .passAndReadAll: return .pass(count, peek: .max)
        case .drop:
            if let ended = forgetDropped(flow) { send(.closed(connection: ended)) }
            return .drop
        }
    }

    func leave(_ flow: FlowNumber) -> FlowVerdict {
        guard sniffing[flow] != nil else { return .allow }
        note(.rest, 5)
        return .pass(.max, peek: 0)
    }

    func outboundVerdict(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading) -> FlowVerdict {
        if isCounting(flow, outbound: true) { return passCounting(flow, offset, count, outbound: true) }
        if let verdict = inspect(flow, offset, count, reading, outbound: true) { return verdict }
        if let verdict = judgeServerName(flow, offset, count, reading) { return verdict }
        if let verdict = decideDeferred(flow, offset, count, reading, outbound: true) { return verdict }
        if lookups[flow] != nil, case .query(let id, let name) = reading.lookup {
            gap(.counted, flow)
            if var entry = lookups[flow] {
                note(.query, Int(id), name)
                if entry.queries.count >= limits.queries { entry.queries.removeAll() }
                entry.queries[id] = name
                lookups[flow] = entry
            }
        }
        return restVerdict(flow, count: count)
    }

    func inboundVerdict(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading) -> FlowVerdict {
        if isCounting(flow, outbound: false) { return passCounting(flow, offset, count, outbound: false) }
        if let verdict = inspect(flow, offset, count, reading, outbound: false) { return verdict }
        if let verdict = decideDeferred(flow, offset, count, reading, outbound: false) { return verdict }
        if lookups[flow] != nil, case .answer(let id, let name) = reading.lookup {
            note(.reply, Int(id), name)
            gap(.counted, flow)
            if var entry = lookups[flow], entry.queries[id] == name {
                entry.queries[id] = nil
                lookups[flow] = entry
                note(.learnt, name, (entry.scope == nil).number)
                actions.append(.learn(name: name, app: entry.scope))
            }
        }
        return restVerdict(flow, count: count)
    }

    func shouldReadName(of flow: FlowNumber) -> Bool {
        let f = facts(flow)
        return engine.readsServerNames && isOutgoing(flow) && (f.transport == .tcp || f.transport == .udp)
    }

    func letThrough(_ flow: FlowNumber) -> FlowVerdict {
        if isCorrected, isDNSLookup(flow) {
            startInspectingLookups(of: flow)
            return .peek(inbound: .max, outbound: .max)
        }
        let readsName = shouldReadName(of: flow)
        note(.readsName, readsName.number)
        let counts = facts(flow).transport == .tcp
        if readsName { sniffing[flow] = Self.maxSniffReads }
        if beginInspecting(flow, readsName: readsName && counts) {
            return .peek(inbound: ProtocolIdentifier.maximumBytes, outbound: readsName && !counts ? .max : ProtocolIdentifier.maximumBytes)
        }
        let awaitsProxy = vpnAdmissions.isAdmitted(Self.key(flow))
        guard readsName || counts || awaitsProxy else { return .allow }
        if counts { ledger.start(flow, now: now, outbound: !readsName) }
        return .peek(inbound: counts ? 1 : 0, outbound: !readsName ? 1 : counts ? Self.firstSniffBytes : .max)
    }

    func isCounting(_ flow: FlowNumber, outbound: Bool) -> Bool { ledger.counts(flow, outbound: outbound) }

    @discardableResult
    func forgetDropped(_ flow: FlowNumber) -> Int? {
        let ended = tracked.remove(flow).map { facts($0).connection }
        openFlows.remove(flow); ledger.forget(flow); recentlyClosed.remove(flow)
        vpnAdmissions.forget(Self.key(flow))
        endInspecting(flow)
        dropping.remove(flow); sniffing[flow] = nil
        noteKept(flow)
        return flowTable.forget(flow) ? ended : nil
    }

    func endInspecting(_ flow: FlowNumber) {
        inspecting[flow] = nil
        lingering.remove(flow)
    }

    func end(_ flow: FlowNumber) {
        update(drop: flow)
        noteCut(flow)
        note(.cut, flow)
    }

    func noteCut(_ flow: FlowNumber) {
        if isCorrected {
            sniffing[flow] = nil; lookups[flow] = nil; dropping.remove(flow)
            endInspecting(flow)
        }
        guard flowTable.cut(flow), tracked.contains(flow) else { return }
        send(.closed(connection: facts(flow).connection))
    }

    func forgetUnseen(_ flows: [FlowNumber]) -> [Int] {
        flows.compactMap { flow in
            if isCorrected, flowTable.isToldClosed(flow) { droppedWithData.insert(flow) }
            openFlows.remove(flow); ledger.forget(flow); recentlyClosed.remove(flow); sniffing[flow] = nil; endInspecting(flow)
            lookups[flow] = nil; undecided.remove(flow); routeNotes.remove(flow); dropping.remove(flow)
            vpnAdmissions.forget(Self.key(flow))
            let ended = tracked.remove(flow).map { facts($0).connection }
            noteKept(flow)
            return flowTable.forget(flow) ? ended : nil
        }
    }

    func passCounting(_ flow: FlowNumber, _ offset: Int, _ count: Int, outbound: Bool) -> FlowVerdict {
        gap(.counted, flow)
        if isRefused(flow) { return .drop }
        let verdict = countedVerdict(flow, offset, count, outbound: outbound)
        switch verdict {
        case .pass(let bytes, _): note(.counts, bytes)
        case .drop: note(.counts, -2)
        default: note(.counts, -1)
        }
        return verdict
    }

    func countedVerdict(_ flow: FlowNumber, _ offset: Int, _ count: Int, outbound: Bool) -> FlowVerdict {
        guard tracked.contains(flow) else { return .allow }
        switch ledger.pass(flow, offset: offset, count: count, outbound: outbound, now: now,
                           sniffing: sniffing[flow] != nil, inspecting: inspecting[flow] != nil) {
        case .pass(let bytes): return .pass(bytes, peek: 1)
        case .linger(let bytes): lingering.insert(flow); return .pass(bytes, peek: 1)
        case .letGo: return .allow
        }
    }

    enum NameStep { case drop(FlowVerdict), needs(Int), done }

    func readServerName(_ flow: FlowNumber, _ reading: FlowReading) -> NameStep? {
        guard let reads = sniffing[flow] else { return nil }
        gap(.naming, flow)
        if isRefused(flow) { return .drop(.drop) }
        switch reading.name {
        case .none: note(.name, 0)
        case .found: note(.name, 1)
        case .needs(let count): note(.name, 2, count)
        }
        if case .needs(let needed) = reading.name, reads > 1 {
            sniffing[flow] = reads - 1
            return .needs(needed)
        }
        sniffing[flow] = nil
        if case .found = reading.name, let verdict = blockByName(flow) { return .drop(verdict) }
        return .done
    }

    func judgeServerName(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading) -> FlowVerdict? {
        guard let step = readServerName(flow, reading) else { return nil }
        let isDatagram = facts(flow).transport == .udp
        switch step {
        case .drop(let verdict): return verdict
        case .needs(let needed) where !isDatagram: return .pass(0, peek: needed)
        case .needs:
            let plan = restPlan(flow)
            return restVerdict(plan == .drop ? plan : .passAndReadAll, flow, count: count)
        case .done: return isDatagram ? nil : passCounting(flow, offset, count, outbound: true)
        }
    }

    func blockByName(_ flow: FlowNumber) -> FlowVerdict? {
        note(.named)
        guard engine.answer(flow, isIncoming: !isOutgoing(flow)).isNameDenied else { return nil }
        note(.nameDenied, facts(flow).connection)
        if let unnamed = forgetDropped(flow) { send(.closed(connection: unnamed)) }
        block(flow, .rules)
        return .drop
    }


    func beginInspecting(_ flow: FlowNumber, readsName: Bool) -> Bool {
        let mayInspect = facts(flow).transport != .icmp && engine.inspects
        note(.mayInspect, mayInspect.number)
        guard mayInspect, inspecting.count - lingering.count < limits.inspected else { return false }
        inspecting[flow] = readsName
        note(.inspects)
        return true
    }

    func inspectFirstData(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict {
        if isCorrected, isDNSLookup(flow) {
            startInspectingLookups(of: flow)
            return outbound ? outboundVerdict(flow, offset, count, reading) : inboundVerdict(flow, offset, count, reading)
        }
        if shouldReadName(of: flow) { sniffing[flow] = Self.maxSniffReads }
        let isInspected = beginInspecting(flow, readsName: false)
        let verdict = (isInspected ? inspect(flow, offset, count, reading, outbound: outbound) : nil)
            ?? (outbound ? judgeServerName(flow, offset, count, reading) : nil) ?? restVerdict(flow, count: count)
        return isRefused(flow) ? .drop : verdict
    }

    func inspect(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict? {
        guard inspecting[flow] != nil else { return nil }
        let mayDrop = isFiltering && !engine.onlyMonitors && !engine.isPaused
        let step = reading.inspection == .drop && !mayDrop ? .pass : reading.inspection
        switch step {
        case .pass: note(.inspected, 0, reading.isFinished.number)
        case .peek(let count): note(.inspected, 1, reading.isFinished.number, count)
        case .drop: note(.inspected, 2, 1)
        }
        if reading.tells { send(.inspected(connection: facts(flow).connection)) }
        gap(.inspected, flow)
        if step == .drop || reading.isFinished { endInspecting(flow) }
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
            forgetDropped(flow)
            return .drop
        case .pass:
            if readsStream, let verdict = judgeServerName(flow, offset, count, reading) { return verdict }
            if facts(flow).transport == .tcp { return passCounting(flow, offset, count, outbound: outbound) }
            if isRefused(flow) { return .drop }
            if outbound, let verdict = judgeServerName(flow, offset, count, reading) { return verdict }
            let rest = restPlan(flow)
            if rest != .allow { return restVerdict(rest, flow, count: count) }
            return reading.isFinished ? leave(flow) : .pass(.max, peek: 0)
        }
    }

    var isFiltering: Bool { enabled && engine.filters }

    func decideDeferred(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict? {
        guard undecided.remove(flow) != nil else { return nil }
        if isCorrected { judging.insert(flow) }
        let verdict = judgeFirstData(flow, offset, count, reading, outbound: outbound)
        if verdict != .pause { judging.remove(flow) }
        return verdict
    }

    private func judgeFirstData(_ flow: FlowNumber, _ offset: Int, _ count: Int, _ reading: FlowReading, outbound: Bool) -> FlowVerdict? {
        let decision = decide(flow)
        gap(.judged, flow)
        switch decision {
        case .allow:
            track(flow)
            gap(.tracked, flow)
            guard isDNSLookup(flow) else { return inspectFirstData(flow, offset, count, reading, outbound: outbound) }
            startInspectingLookups(of: flow)
            return nil
        case .deny(let reason):
            block(flow, reason)
            return .drop
        case .ask(var item):
            (item.pausedOnData, item.firstData) = (true, (offset, count, reading, outbound))
            guard let unanswered = hold(flow, item) else { return .pause }
            guard unanswered.action != .deny else {
                block(flow, unanswered.reason)
                return .drop
            }
            track(flow)
            return inspectFirstData(flow, offset, count, reading, outbound: outbound)
        }
    }


    func track(_ flow: FlowNumber) {
        judging.remove(flow)
        let evicted = forgetUnseen(flowTable.heard(flow, now: now))
        tracked.insert(flow)
        openFlows.insert(flow)
        if vpnAdmissions.isAdmitted(Self.key(flow)) {
            note(.admissionClock, Int(admissionNow * 1_000_000))
            vpnAdmissions.letThrough(Self.key(flow), at: admissionNow)
            runsAdmissionTimer = true
        }
        noteSent(flow)
        for connection in evicted { send(.closed(connection: connection)) }
        send(.opened(flow))
        note(.tracked, flow, evicted.count)
        let early = routeNotes.remove(flow) != nil
        if early { send(.routed(connection: facts(flow).connection)) }
    }

    func noteSent(_ flow: FlowNumber) {
        let f = facts(flow)
        guard isOutgoing(flow), f.transport != .tcp else { return }
        udpPeers.recordSent(pid: f.pid, ip: Self.address(f.peer), port: UInt16(f.port), at: date)
    }

    func startInspectingLookups(of flow: FlowNumber) {
        lookups[flow] = Lookups(scope: facts(flow).isSystemResolver ? nil : facts(flow).app)
    }

    func take(report flow: FlowNumber, closing: Bool, totalIn: UInt64, totalOut: UInt64) {
        begin(.report, flow, closing ? 3 : 4, Int(totalIn), Int(totalOut))
        let id = Self.key(flow), f = facts(flow)
        if closing {
            undecided.remove(flow); judging.remove(flow); lookups[flow] = nil; routeNotes.remove(flow); openFlows.remove(flow); sniffing[flow] = nil; endInspecting(flow)
            dropping.remove(flow)
            vpnAdmissions.forget(id)
            gap(.counted, flow)
        }
        var evicted: [Int] = []
        defer { for connection in evicted { send(.closed(connection: connection)) } }
        if now - lastClosedPrune >= 1 {
            lastClosedPrune = now
            for closed in ledger.prune(now: now) { recentlyClosed.remove(closed) }
        }
        let wasTold = flowTable.isToldClosed(flow)
        let known: Bool?
        if tracked.contains(flow) {
            noteSent(flow)
            if closing { _ = flowTable.forget(flow) } else { evicted = forgetUnseen(flowTable.heard(flow, now: now)) }
            known = closing
        } else if closing, recentlyClosed.contains(flow) {
            known = false
        } else {
            known = nil
        }
        let added = ledger.report(flow, totalIn: totalIn, totalOut: totalOut, closing: closing, counts: known != nil)
        guard let firstClose = known else { return }
        if firstClose {
            tracked.remove(flow)
            if wasTold {
                ledger.forget(flow)
            } else {
                if ledger.close(flow, now: now) { recentlyClosed.removeAll() }
                recentlyClosed.insert(flow)
            }
        }
        if !wasTold, added.received > 0 || added.sent > 0 { send(.traffic(connection: f.connection, received: added.received, sent: added.sent)) }
        if firstClose, !wasTold { send(.closed(connection: f.connection)) }
        noteKept(flow)
        if added.received > 0 || added.sent > 0 { send(.sample(app: f.app, received: added.received, sent: added.sent)) }
    }

    func moveOn(to rules: FilterRules) { engine = rules }

    func cutOpenFlows(_ rules: FilterRules) {
        for flow in openFlows.intersection(tracked).sorted() {
            note(.applies, flow, rules.cuts.contains(flow).number)
            if rules.cuts.contains(flow) { cut(flow) }
        }
    }

    func cutUnroutedFlows(_ rules: FilterRules) {
        note(.proxyRuns, isProxyRunning.number)
        guard rules.hasRelayRules, isProxyRunning else { return }
        for flow in openFlows.intersection(tracked).sorted() where isOutgoing(flow) {
            note(.relays, flow, relayed.contains(flow).number)
            if relayed.contains(flow) { continue }
            note(.unrelayed, flow, rules.answer(flow).isKillSwitch.number)
            guard rules.answer(flow).isKillSwitch else { continue }
            cut(flow)
        }
    }

    func noteRoute(_ flow: FlowNumber) {
        begin(.route, flow)
        if tracked.contains(flow) {
            gap(.counted, flow)
            send(.routed(connection: facts(flow).connection))
            return
        }
        if routeNotes.count >= limits.routeNotes { routeNotes.removeAll() }
        routeNotes.insert(flow)
    }

    var known: [String: Set<FlowNumber>] {
        ["tracked": tracked, "open": openFlows, "sniffing": Set(sniffing.keys), "inspecting": Set(inspecting.keys), "lingering": lingering,
         "dropping": dropping, "undecided": undecided, "lookups": Set(lookups.keys), "held": heldFlows, "ledger": counted,
         "admitted": seen.filter { vpnAdmissions.isAdmitted(Self.key($0)) }]
    }

    func finish(_ flow: FlowNumber, _ verdict: FlowDecision) {
        guard let peek = held[flow] else { return }
        let holds = verdict.action != .deny && killSwitchHolds(flow, peek, in: engine)
        let verdict = holds ? FlowDecision(action: .deny, reason: .routeDown) : verdict
        gap(.finishing, flow)
        heldAlerts.release(Self.key(flow))
        guard let item = held.removeValue(forKey: flow) else { return }
        ending.remove(flow)
        gap(.released, flow)
        note(.finished, flow, (verdict.action != .deny).number)
        send(.alertClosed(flow))
        if verdict.action == .deny {
            judging.remove(flow)
            block(flow, verdict.reason)
            note(.resume, FlowRecorder.dropped)
            actions.append(.resume(flow, .drop))
            if item.pausedOnData { droppedWithData.insert(flow) }
            return
        }
        track(flow)
        gap(.tracked, flow)
        if item.pausedOnData {
            let verdict = item.firstData.map { inspectFirstData(flow, $0.offset, $0.count, $0.reading, outbound: $0.outbound) }
            note(.resume)
            actions.append(.resume(flow, verdict ?? .allow))
        } else {
            note(.resume)
            let verdict = letThrough(flow)
            note(verdict)
            actions.append(.resume(flow, verdict))
        }
    }


    func setLate(_ flow: FlowNumber, _ late: Bool) {
        if late { dropping.insert(flow) } else { dropping.remove(flow) }
    }

    func rulesToJudge(_ flow: FlowNumber) -> FilterRules { engine }

    func isReply(_ f: FlowFacts) -> Bool { udpPeers.isReply(pid: f.pid, from: Self.address(f.peer), port: UInt16(f.port), at: date) }

    var counted: Set<FlowNumber> { ledger.openFlows }


    func hold(_ flow: FlowNumber, _ item: Held) -> FlowDecision? {
        let requiresAllow = item.question == .none && engine.answer(flow, isIncoming: item.isIncoming).requiresAllow
        let suspect = [.changedCode, .readSecret].contains(item.question) ? Self.key(facts(flow).app) : nil
        note(.clock, Int(now * 1_000_000))
        guard heldAlerts.hold(Self.key(flow), now: now, wait: engine.heldSeconds, requiresAllow: requiresAllow, suspect: suspect) else {
            note(.held, flow, FilterRecording.alert(flow), 0, (engine.allowUnanswered && !requiresAllow).number)
            return FlowDecision(action: engine.allowUnanswered && !requiresAllow ? .allow : .deny, reason: .unanswered)
        }
        held[flow] = item
        note(.held, flow, FilterRecording.alert(flow), 1, 0)
        runsHeldTimer = true
        gap(.held, flow)
        send(.alert(flow))
        return nil
    }

    func endDueHeld() {
        guard runsHeldTimer else { return }
        begin(.heldTick)
        note(.clock, Int(now * 1_000_000))
        let due = takeDue().filter { ends(Self.number($0.id)) }
        if heldCount == 0 { runsHeldTimer = false }
        let current = engine
        for (id, expiry) in due {
            let flow = Self.number(id)
            gap(.due, flow)
            guard let item = held[flow] else { continue }
            let (decided, allow, asked) = settle(flow, item, allowing: expiry.allows, in: current)
            if let decided { finish(flow, decided); continue }
            switch expiry {
            case .unansweredAllow, .unansweredDeny:
                finish(flow, FlowDecision(action: allow ? .allow : .deny, reason: .unanswered))
            case .noAppAllow, .noAppDeny:
                let isAboutProgram = item.isAboutProgram && asked.isUnchanged
                let withoutApp = current.answer(flow, isIncoming: item.isIncoming).isAllowedWithoutApp
                note(.withoutApp, flow, withoutApp.number)
                finish(flow, FlowDecision(action: isAboutProgram && allow || withoutApp ? .allow : .deny, reason: .quit))
            }
        }
    }

    func appConnected(_ connected: Bool) {
        begin(.app, connected.number)
        hasClient = connected
        heldAlerts.appConnected(connected, now: now)
    }

    func decideHeld(in engine: FilterRules) {
        for (flow, item) in heldForRules() {
            let verdict = reconsider(flow, item, in: engine)
            if verdict.action != .ask { gap(.decided, flow) }
            if verdict.action != .ask, claims(flow) { finish(flow, FlowDecision(action: verdict.action, reason: verdict.reason)) }
        }
    }

    func resolve(_ flow: FlowNumber, allow: Bool, origin: AlertDecision.Origin?) {
        begin(.answer, FilterRecording.alert(flow), allow.number, origin == nil ? 0 : origin == .user ? 1 : 2)
        var (answer, isAboutSuspect) = answer(flow, allow: allow, origin: origin)
        if answer != .ignored, !ends(flow) { answer = .ignored }
        let suspect = isAboutSuspect && held[flow] != nil
        gap(.answered, flow)
        guard let origin, answer != .ignored else { return }
        var allow = answer == .allow
        if origin != .user, let item = held[flow] {
            let (decided, settled, _) = settle(flow, item, allowing: allow, in: engine)
            if let decided { finish(flow, decided); return }
            if allow, !settled { finish(flow, FlowDecision(action: .deny, reason: .onlyUser)); return }
            allow = settled
        }
        gap(.settled, flow)
        if allow, origin == .user, held[flow]?.question == .newServer {
            allowServer(of: flow)
        }
        if allow, origin == .user, suspect {
            note(.acknowledged)
            actions.append(.acknowledge(flow))
        }
        finish(flow, FlowDecision(action: allow ? .allow : .deny, reason: origin == .user ? .user : .automatic))
    }

    func stopFilter() {
        actions.append(.tellProxy)
        (runsAdmissionTimer, runsHeldTimer) = (false, false)
        let pending = held.sorted { $0.key < $1.key }
        for (flow, _) in pending { heldAlerts.release(Self.key(flow)) }
        held.removeAll()
        for (flow, _) in pending { actions.append(.resume(flow, .allow)) }
    }

    var heldCount: Int { heldAlerts.count }


    func question(_ flow: FlowNumber, _ answer: FilterRules.Answer, in engine: FilterRules) -> FilterRules.Question {
        let f = facts(flow)
        if answer.question == .changedCode || answer.question == .readSecret, !f.isLoopback {
            if answer.question == .readSecret {
                note(.suspect, suspect(flow, answer))
                if rememberSuspect(suspect(flow, answer)) { send(.suspect(flow)) }
            }
            if answer.question == .readSecret || answer.isByRule, !engine.onlyMonitors, hasClient { return answer.question }
        }
        return answer.question == .newServer && !f.isLoopback && hasClient && !allowedNewServers.contains([f.app, f.peer]) ? .newServer : .none
    }

    func suspect(_ flow: FlowNumber, _ answer: FilterRules.Answer) -> Int { answer.suspect ?? facts(flow).app * 1_000 + facts(flow).peer }

    @discardableResult func rememberSuspect(_ suspect: Int) -> Bool {
        if reportedSuspects.count >= limits.remembered { reportedSuspects.removeAll() }
        return reportedSuspects.insert(suspect).inserted
    }

    func allowServer(of flow: FlowNumber) {
        if allowedNewServers.count >= limits.remembered { allowedNewServers.removeAll() }
        allowedNewServers.insert([facts(flow).app, facts(flow).peer])
    }

    func takeDue() -> [(id: UUID, expiry: HeldAlerts.Expiry)] { heldAlerts.due(now: now, allowUnanswered: engine.allowUnanswered) }
    func heldForRules() -> [(FlowNumber, Held)] { held.sorted { $0.key < $1.key }.map { ($0.key, $0.value) } }
    func answer(_ flow: FlowNumber, allow: Bool, origin: AlertDecision.Origin?) -> (HeldAlerts.Answer, isAboutSuspect: Bool) {
        (heldAlerts.answer(Self.key(flow), allow: allow, origin: origin), heldAlerts.suspect(of: Self.key(flow)) != nil)
    }

    func callbackReturned(_ flow: FlowNumber) {}
    func returned(_ flow: FlowNumber) {}
    var returnsByItself = true
}
