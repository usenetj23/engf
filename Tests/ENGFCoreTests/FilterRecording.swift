import Foundation
@testable import ENGFCore

struct FilterRecording {
    struct Entry: Hashable {
        var kind: FlowRecorder.Kind
        var values: [Int]
        func value(_ index: Int) -> Int { values.indices.contains(index) ? values[index] : 0 }
        func flag(_ index: Int) -> Bool { value(index) == 1 }
        func pick<T>(_ index: Int, of items: [T]) -> T { items[min(items.count - 1, max(0, value(index)))] }
    }

    struct Line: Equatable {
        var at: TimeInterval
        var took: TimeInterval
        var event: Entry
        var notes: [Entry]

        func first(_ kind: FlowRecorder.Kind) -> Entry? { notes.first { $0.kind == kind } }
        func all(_ kind: FlowRecorder.Kind) -> [Entry] { notes.filter { $0.kind == kind } }
        func has(_ kind: FlowRecorder.Kind) -> Bool { first(kind) != nil }
    }

    static func alert(_ flow: FlowNumber) -> Int { flow + 1_000_000 }

    var lines: [Line]

    init(_ lines: [Line]) { self.lines = lines }

    static func read(_ text: String) -> (recordings: [FilterRecording], unreadable: Int) {
        var found: [FilterRecording] = [], unreadable = 0
        for text in text.split(separator: "\n") {
            guard let line = line(text), line.event.kind == .began || !found.isEmpty else { unreadable += 1; continue }
            if line.event.kind == .began { found.append(FilterRecording([])) } else { found[found.count - 1].lines.append(line) }
        }
        return (found.map { FilterRecording($0.lines.enumerated().sorted { ($0.element.at, $0.offset) < ($1.element.at, $1.offset) }.map(\.element)) }, unreadable)
    }

    private static func line(_ text: Substring) -> Line? {
        let parts = text.split(separator: ";").map { $0.split(separator: " ") }
        guard let head = parts.first, head.count >= 3, let at = Double(head[0]), let took = Double(head[1]), let event = entry(head.dropFirst(2)) else { return nil }
        let notes = parts.dropFirst().compactMap { entry($0[...]) }
        guard notes.count == parts.count - 1 else { return nil }
        return Line(at: at / 1_000_000, took: took / 1_000_000, event: event, notes: notes)
    }

    private static func entry(_ words: ArraySlice<Substring>) -> Entry? {
        guard let word = words.first, let kind = FlowRecorder.Kind(rawValue: String(word)) else { return nil }
        let values = words.dropFirst().compactMap { Int($0) }
        return values.count == words.count - 1 ? Entry(kind: kind, values: values) : nil
    }


    struct Difference: CustomStringConvertible {
        enum Cause: Int { case plain, follows, overlapped, intended }
        var line: Int
        var kind: FlowRecorder.Kind
        var recorded: String
        var replayed: String
        var cause: Cause
        var description: String { "line \(line) \(kind) (\(cause)): \(recorded), replayed \(replayed)" }
    }

    var startsWithTheFilter: Bool { lines.contains { $0.event.kind == .started } }

    struct Result {
        var compared = 0
        var skipped = 0
        var unknown = 0
        var differences: [Difference] = []
        var plain: Int { count(.plain) }
        func count(_ cause: Difference.Cause) -> Int { differences.count { $0.cause == cause } }
    }

    func replay(limits: ReferenceFilter.Limits = .init(), ignoring: Set<FlowRecorder.Kind> = [],
                on make: (FilterRules, ReferenceFilter.Limits, @escaping (FlowNumber) -> FlowFacts) -> ReferenceFilter = { ReferenceFilter($0, limits: $1, facts: $2) },
                _ prepare: (ReferenceFilter) -> Void = { _ in }) -> Result {
        let (facts, flowOfAlert) = flows(), late = lateReadings()
        let filter = make(FilterRules(), limits) { facts[$0] ?? FlowFacts() }
        prepare(filter)
        filter.returnsByItself = !lines.contains { $0.event.kind == .returned }
        var result = Result(), opened: Set<FlowNumber> = [], before = Before()
        var ended: Set<FlowNumber> = [], refused: Set<FlowNumber> = []
        var lookups: Set<FlowNumber> = []
        var tainted: Set<FlowNumber> = [], placesThen = Places(), placesNow = Places()
        if let first = lines.lazy.compactMap({ $0.first(.rules) }).first { filter.amend { Self.take(first, into: &$0) } }
        for (index, line) in lines.enumerated() {
            filter.now = line.first(.clock).map { TimeInterval($0.value(0)) / 1_000_000 } ?? line.at
            if let clock = line.first(.admissionClock) { filter.admissionLead = TimeInterval(clock.value(0)) / 1_000_000 - filter.now }
            var flow = line.event.value(0)
            switch line.event.kind {
            case .report where ![Self.closing, Self.statistics].contains(line.event.value(1)): continue
            case .open: opened.insert(flow)
            case .answer, .returned:
                guard let held = flowOfAlert[flow], opened.contains(held) else { result.skipped += 1; continue }
                flow = held
            case .outbound, .inbound, .report:
                guard opened.contains(flow) else { result.skipped += 1; continue }
            default: break
            }
            result.unknown += before.teach(filter, line, flow, facts[flow] ?? FlowFacts())
            amend(filter, with: line, flow: flow)
            let firstCounts = filter.held.compactMapValues { $0.firstData?.count }
            filter.recorded = []
            _ = filter.takeActions()
            apply(line, flow, line.first(.held)?.flag(2) == true ? late[flow] ?? FlowReading() : Self.reading(of: line.notes), to: filter)
            result.compared += 1
            let comparable = { (notes: [Entry]) in
                Self.comparable(notes, of: line, flow, opened, facts, flowOfAlert).filter { !ignoring.contains($0.note.kind) }
            }
            let isData = [.inbound, .outbound].contains(line.event.kind)
            let was = comparable(line.notes), now = comparable(filter.recorded?.last?.notes ?? [])
            let verdicts = Self.verdicts(of: line, flow, firstCounts).filter { opened.contains($0.key) }
            let given = Self.verdicts(filter.actions).filter { verdicts[$0.key] != nil }
            defer {
                tainted.subtract(Self.forgotten(was, now))
                let cut = Set(line.all(.cut).map { $0.value(0) })
                ended.formUnion(cut)
                ended.formUnion(given.filter { $0.value == .drop }.keys)
                if filter.isNew {
                    cut.forEach { placesNow.leave($0) }
                    tainted.formUnion(cut)
                }
            }
            if filter.isNew, !isData || line.has(.held) {
                for (flow, verdict) in given where verdict != verdicts[flow] && verdict.readsAll { lookups.insert(flow) }
            }
            if filter.isNew, isData, ended.contains(flow), given[flow] == .drop {
                refused.insert(flow)
                placesNow.leave(flow)
                tainted.insert(flow)
            }
            let isUneven = placesThen.uneven(with: placesNow, among: tainted)
            placesThen.take(was)
            placesNow.take(now)
            guard was != now || verdicts != given else { continue }
            let flows = Set((was + now).map(\.flow)).union(verdicts.keys)
            let differing = flows.filter { flow in was.filter { $0.flow == flow } != now.filter { $0.flow == flow } || verdicts[flow] != given[flow] }
            let takesPlace = Places.kinds.contains { kind in
                isUneven.contains(kind) && was.filter { $0.note.kind == kind }.map(\.note) != now.filter { $0.note.kind == kind }.map(\.note)
            }
            let isIntended = !differing.isEmpty && differing.allSatisfy { lookups.contains($0) || refused.contains($0) && given[$0]?.passes != true }
            let cause: Difference.Cause = isIntended ? .intended : isOverlapped(index) ? .overlapped : takesPlace || !tainted.isDisjoint(with: differing) ? .follows : .plain
            if cause != .plain, Set(was) != Set(now) || verdicts != given { tainted.formUnion(differing) }
            let (recorded, replayed) = Self.apart(was, now)
            result.differences.append(Difference(line: index, kind: line.event.kind, recorded: "\(recorded) \(verdicts)", replayed: "\(replayed) \(given)", cause: cause))
        }
        return result
    }

    struct Noted: Hashable {
        var flow: FlowNumber
        var note: Entry
    }

    private struct Places {
        static let kinds: [FlowRecorder.Kind] = [.held, .inspects, .tracked]
        private var taken: [FlowRecorder.Kind: Set<FlowNumber>] = [:]

        mutating func take(_ noted: [Noted]) {
            for (flow, note) in noted.map({ ($0.flow, $0.note) }) {
                switch note.kind {
                case .held where note.flag(2), .inspects, .tracked: taken[note.kind, default: []].insert(flow)
                case .finished: taken[.held]?.remove(flow)
                case .inspected where note.value(0) == 2 || note.flag(1): taken[.inspects]?.remove(flow)
                case .kept:
                    if note.value(1) & 1 == 0 { taken[.tracked]?.remove(flow) }
                    if note.value(1) & 1 << 5 == 0 { taken[.inspects]?.remove(flow) }
                default: break
                }
            }
        }

        mutating func leave(_ flow: FlowNumber) { for kind in taken.keys where kind != .tracked { taken[kind]?.remove(flow) } }

        func uneven(with other: Places, among flows: Set<FlowNumber>) -> Set<FlowRecorder.Kind> {
            Set(Self.kinds.filter { (taken[$0] ?? []).intersection(flows) != (other.taken[$0] ?? []).intersection(flows) })
        }
    }

    private static func forgotten(_ was: [Noted], _ now: [Noted]) -> Set<FlowNumber> {
        let gone = { (noted: [Noted]) in Set(noted.filter { $0.note.kind == .kept && $0.note.value(1) & ~(1 << 3) == 0 }.map(\.flow)) }
        return gone(was).intersection(gone(now))
    }

    private struct Before {
        private var suspects: Set<Int> = [], routes: Set<FlowNumber> = [], peers: Set<[Int]> = []

        mutating func teach(_ filter: ReferenceFilter, _ line: Line, _ flow: FlowNumber, _ facts: FlowFacts) -> Int {
            var taught = 0
            if line.event.kind == .route { routes.insert(flow) }
            if let suspect = line.first(.suspect)?.value(0), suspects.insert(suspect).inserted, !line.notes.contains(where: { $0.told == .suspect }) {
                filter.rememberSuspect(suspect)
                taught += 1
            }
            var opening: FlowNumber?
            for note in line.notes where line.event.kind != .route {
                if note.kind == .tracked { opening = note.value(0) }
                guard note.told == .routed, let its = opening, !routes.contains(its) else { continue }
                filter.routeNotes.insert(its)
                taught += 1
            }
            guard line.has(.judged), let e = line.first(.facts), facts.transport != .tcp else { return taught }
            let peer = [Int(facts.pid), facts.peer, facts.port]
            if !e.flag(2) { peers.insert(peer) } else if !e.flag(3), !peers.contains(peer) {
                filter.udpPeers.recordSent(pid: facts.pid, ip: ReferenceFilter.address(facts.peer), port: UInt16(facts.port), at: filter.date)
                taught += 1
            }
            return taught
        }
    }

    static let closing = 3, statistics = 4

    private func isOverlapped(_ index: Int) -> Bool {
        let line = lines[index]
        return lines[..<index].suffix(200).contains { $0.at + $0.took > line.at } || lines[(index + 1)...].first.map { $0.at < line.at + line.took } == true
    }

    private func flows() -> (facts: [FlowNumber: FlowFacts], flowOfAlert: [Int: FlowNumber]) {
        var (facts, alerts): ([FlowNumber: FlowFacts], [Int: FlowNumber]) = ([:], [:])
        for line in lines {
            for held in line.all(.held) { alerts[held.value(1)] = held.value(0) }
            guard [.open, .outbound, .inbound].contains(line.event.kind) else { continue }
            let flow = line.event.value(0)
            var f = facts[flow] ?? FlowFacts()
            if line.event.kind == .open { f.hasAddress = !line.has(.waits) || line.has(.judged) }
            if line.has(.unaddressed) { f.hasAddressWithData = false }
            if let e = line.first(.facts) {
                f.transport = e.pick(0, of: [.tcp, .udp, .icmp])
                (f.port, f.isIncoming) = (e.value(1), e.flag(2))
                (f.hasName, f.isAddressUnspecified, f.isLoopback, f.isSystemResolver) = (e.flag(4), e.flag(5), e.flag(6), e.flag(7))
                (f.pid, f.peer, f.app, f.connection) = (Int32(clamping: e.value(8)), e.value(9), e.value(10), e.value(11))
            }
            facts[flow] = f
        }
        return (facts, alerts)
    }

    private static func take(_ e: Entry, into rules: inout FilterRules) {
        (rules.filters, rules.isLockdown, rules.onlyMonitors, rules.isPaused) = (e.flag(0), e.flag(1), e.flag(2), e.flag(3))
        (rules.modeAllows, rules.allowUnanswered, rules.heldSeconds) = (e.flag(4), e.flag(5), TimeInterval(e.value(6)))
        (rules.readsServerNames, rules.relays, rules.killSwitches) = (e.flag(7), e.flag(8), e.flag(9))
    }

    private func amend(_ filter: ReferenceFilter, with line: Line, flow: FlowNumber) {
        if line.event.kind == .open { filter.amend(filters: line.event.flag(1), proxyRuns: line.event.flag(2), hasClient: line.event.flag(3)) }
        if let runs = line.first(.proxyRuns) { filter.isProxyRunning = runs.flag(0) }
        for e in line.all(.relays) { if e.flag(1) { filter.relayed.insert(e.value(0)) } else { filter.relayed.remove(e.value(0)) } }
        filter.amend { rules in
            if let e = line.first(.rules) { Self.take(e, into: &rules) }
            if line.has(.mayInspect) { rules.inspects = line.all(.mayInspect).contains { $0.flag(0) } }
            rules.cuts = Set(line.all(.applies).filter { $0.flag(1) }.map { $0.value(0) })
            func set(_ flow: FlowNumber, _ change: (inout FilterRules.Answer) -> Void) {
                var answer = rules.answers[flow] ?? .init()
                change(&answer)
                (rules.answers[flow], rules.incoming[flow]) = (answer, answer)
            }
            func take(_ values: ArraySlice<Int>, of flow: FlowNumber) {
                let e = Entry(kind: .judged, values: Array(values))
                set(flow) { answer in
                    answer.action = e.pick(0, of: [.allow, .deny, .ask, .pass])
                    (answer.goesThroughVPN, answer.isByRule, answer.requiresAllow) = (e.flag(1), e.flag(3), e.flag(4))
                }
            }
            if let e = line.first(.judged) {
                take(e.values[...], of: flow)
                set(flow) { answer in
                    (answer.question, answer.suspect) = (line.has(.suspect) ? .readSecret : .none, line.first(.suspect)?.value(0))
                    if let asks = line.first(.asks) { answer.question = asks.flag(0) ? .newServer : asks.flag(1) ? .readSecret : .changedCode }
                }
            }
            for e in line.all(.reconsidered) { take(e.values.dropFirst(), of: e.value(0)) }
            for e in line.all(.withoutApp) { set(e.value(0)) { $0.isAllowedWithoutApp = e.flag(1) } }
            for e in line.all(.unrelayed) { set(e.value(0)) { $0.isKillSwitch = e.flag(1) } }
            if !filter.isProxyRunning { for e in line.all(.unguarded) { set(e.value(0)) { $0.isKillSwitch = e.flag(1) } } }
            if line.has(.named) { set(flow) { $0.isNameDenied = line.has(.nameDenied) } }
        }
    }

    private func lateReadings() -> [FlowNumber: FlowReading] {
        var found: [FlowNumber: FlowReading] = [:]
        for line in lines where ![.open, .outbound, .inbound].contains(line.event.kind) {
            for (index, note) in line.notes.enumerated() where note.kind == .finished { found[note.value(0)] = Self.reading(of: Self.untilNext(line.notes[(index + 1)...])) }
        }
        return found
    }

    private static func untilNext(_ notes: ArraySlice<Entry>) -> [Entry] { Array(notes.prefix { ![.finished, .reconsidered].contains($0.kind) }) }

    private func apply(_ line: Line, _ flow: FlowNumber, _ reading: FlowReading, to filter: ReferenceFilter) {
        let event = line.event
        switch event.kind {
        case .open: filter.handleNewFlow(flow)
        case .outbound, .inbound: filter.handleData(flow, outbound: event.kind == .outbound, offset: event.value(1), count: event.value(2), reading)
        case .report:
            filter.take(report: flow, closing: event.value(1) == Self.closing, totalIn: UInt64(max(0, event.value(2))), totalOut: UInt64(max(0, event.value(3))))
        case .answer: filter.resolve(flow, allow: event.flag(1), origin: event.pick(2, of: [nil, .user, .alertsOff]))
        case .returned: filter.returned(flow)
        case .heldTick: filter.endDueHeld()
        case .admissionTick: filter.dropUntakenAdmissions()
        case .rebuild where line.has(.rules): filter.rebuild(filter.engine)
        case .strict: filter.enforceStrict(filter.engine)
        case .check:
            let moved = line.first(.moved)
            filter.checkSchedules(filter.engine, schedulesMoved: moved?.flag(0) == true, timedRuleEnded: moved?.flag(1) == true,
                                  routeEnded: moved?.flag(3) == true, pauseEnded: moved?.flag(2) == true)
        case .app: filter.appConnected(event.flag(0))
        case .takes: filter.takeVPNAdmission(flow, relays: false)
        case .declines: filter.declineUnlessAdmitted(flow)
        case .route: filter.noteRoute(flow)
        case .intercepts: filter.proxy(runs: true)
        case .enabled: filter.setEnabled(event.flag(0))
        default: break
        }
    }

    private static func reading(of notes: [Entry]) -> FlowReading {
        func first(_ kind: FlowRecorder.Kind) -> Entry? { notes.first { $0.kind == kind } }
        var reading = FlowReading()
        if first(.named) != nil { reading.name = .found }
        if let name = first(.name) { reading.name = name.pick(0, of: [.none, .found, .needs(name.value(1))]) }
        if let e = first(.inspected) { (reading.inspection, reading.isFinished) = (e.pick(0, of: [.pass, .peek(e.value(2)), .drop]), e.flag(1)) }
        reading.tells = notes.contains { $0.told == .inspected }
        if let e = first(.query) { reading.lookup = .query(id: UInt16(truncatingIfNeeded: e.value(0)), name: e.value(1)) }
        if let e = first(.reply) { reading.lookup = .answer(id: UInt16(truncatingIfNeeded: e.value(0)), name: e.value(1)) }
        return reading
    }


    private static func comparable(_ notes: [Entry], of line: Line, _ flow: FlowNumber, _ opened: Set<FlowNumber>, _ facts: [FlowNumber: FlowFacts],
                                   _ flowOfAlert: [Int: FlowNumber]) -> [Noted] {
        var found: [Noted] = [], current = flow, opening = flow, renamed: Int?
        let isLoop = [.rebuild, .strict, .check, .intercepts, .heldTick, .admissionTick].contains(line.event.kind)
        if isLoop { current = 0 }
        for var note in notes where ![.rules, .moved, .facts, .proxyRuns, .clock, .admissionClock].contains(note.kind) {
            if let its = note.flow { current = its } else if note.kind == .proxyTold { current = 0 }
            if note.flow != nil, note.kind != .kept { opening = current }
            if note.told == .opened { current = opening }
            if note.kind == .tracked { note.values = [note.value(0)] }
            let row = facts[current]?.connection ?? 0
            if note.kind == .held { note.values[1] = alert(current) }
            if note.kind == .nameDenied { (renamed, note.values) = (note.value(0), [row]) }
            if note.told == .blocked, note.value(1) == renamed { note.values[1] = row }
            if note.told == .alert || note.told == .alertClosed, let its = flowOfAlert[note.value(1)] { note.values[1] = alert(its) }
            if current == 0 || opened.contains(current) { found.append(Noted(flow: current, note: note)) }
        }
        if isLoop { found = found.enumerated().sorted { ($0.element.flow, $0.offset) < ($1.element.flow, $1.offset) }.map(\.element) }
        return found
    }

    private static func apart(_ was: [Noted], _ now: [Noted]) -> (String, String) {
        let same = zip(was, now).prefix { $0 == $1 }.count
        let text = { (notes: [Noted]) in notes.dropFirst(same).prefix(4).map { "\($0.note.kind)\($0.note.values)" }.joined(separator: " ") }
        return (text(was), text(now))
    }

    private static func verdicts(_ actions: [FilterAction]) -> [FlowNumber: FlowVerdict] {
        actions.reduce(into: [:]) { found, action in
            switch action {
            case .verdict(let flow, let verdict), .resume(let flow, let verdict): found[flow] = verdict
            default: break
            }
        }
    }

    private static func verdicts(of line: Line, _ flow: FlowNumber, _ firstCounts: [FlowNumber: Int]) -> [FlowNumber: FlowVerdict] {
        switch line.event.kind {
        case .open: return [flow: line.event.flag(1) ? verdict(line.notes, count: 0) ?? .allow : .allow]
        case .outbound, .inbound: return verdict(line.notes, count: line.event.value(2)).map { [flow: $0] } ?? [:]
        default:
            return line.notes.enumerated().reduce(into: [:]) { found, note in
                guard note.element.kind == .finished else { return }
                let its = note.element.value(0)
                found[its] = verdict(untilNext(line.notes[(note.offset + 1)...]), count: firstCounts[its] ?? 0) ?? .allow
            }
        }
    }

    private static func verdict(_ notes: [Entry], count: Int) -> FlowVerdict? {
        for note in notes.reversed() {
            switch note.kind {
            case .verdict: return note.value(0) == FlowRecorder.dropped ? .drop : .peek(inbound: note.value(1), outbound: note.value(2))
            case .counts: return note.value(0) == -2 ? .drop : note.value(0) < 0 ? .allow : .pass(note.value(0), peek: 1)
            case .rest: return note.pick(0, of: [.allow, .pass(count, peek: 1), .pass(count, peek: .max), .drop])
            case .tell where note.told == .blocked: return .drop
            case .held where note.flag(2): return .pause
            case .name where note.value(0) == 2: return .pass(0, peek: note.value(1))
            case .inspected: return note.pick(0, of: [note.flag(1) ? .allow : .pass(.max, peek: 0), .pass(0, peek: note.value(2)), .drop])
            case .unaddressed: return note.flag(0) ? .drop : note.flag(1) || note.flag(2) ? .allow : .drop
            default: continue
            }
        }
        return nil
    }
}

private extension FilterRecording.Entry {
    var told: FlowRecorder.Told? { kind == .tell ? FlowRecorder.Told(rawValue: value(0)) : nil }
    var flow: FlowNumber? {
        [.held, .reconsidered, .finished, .cut, .tracked, .withoutApp, .relays, .unguarded, .unrelayed, .applies, .kept].contains(kind) ? value(0) : nil
    }
}
