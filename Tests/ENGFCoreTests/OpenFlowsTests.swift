import Foundation
import Testing
@testable import ENGFCore

@Suite("Open flows") struct OpenFlowsTests {
    private let date = Date(timeIntervalSinceReferenceDate: 1_000)
    private let route = RouteOutcome(kind: .direct, target: "")

    private func open(_ flows: OpenFlows<Int, Int>, _ id: UUID, _ item: Int, now: TimeInterval = 0) -> (OpenFlows<Int, Int>.Opening, gone: [(id: UUID, item: Int, tell: Bool)]) {
        flows.judge(id)
        return flows.open(id, item, peer: nil, now: now, date: date, clock: 0)
    }

    @Test func anIdKeepsItsBytesAcrossTheBoundary() throws {
        let id = try #require(UUID(uuidString: "00112233-4455-6677-8899-AABBCCDDEEFF"))
        #expect(id.halves.high == 0x0011_2233_4455_6677 && id.halves.low == 0x8899_AABB_CCDD_EEFF)
        #expect(UUID(high: id.halves.high, low: id.halves.low) == id)
        let flows = OpenFlows<Int, Int>(), other = UUID(high: id.halves.high, low: 1)
        _ = open(flows, id, 1)
        _ = open(flows, other, 2)
        #expect(flows[id] == 1 && flows[other] == 2 && flows.all.count == 2)
    }

    @Test func aFlowNobodyJudgedOrJudgedByOldRulesIsNotOpened() {
        let flows = OpenFlows<Int, Int>(), id = UUID()
        #expect(flows.open(id, 1, peer: nil, now: 0, date: date, clock: 0).0 == .stale && !flows.isKept(id))
        flows.judge(id)
        flows.rulesChanged()
        #expect(flows.open(id, 1, peer: nil, now: 0, date: date, clock: 0).0 == .stale && flows[id] == nil)
        #expect(open(flows, id, 1).0 == .open && flows[id] == 1)
    }

    @Test func aFlowJudgedBeforeALookThroughTheOpenOnesIsJudgedAgain() {
        let flows = OpenFlows<Int, Int>(), ids = [UUID(), UUID()]
        _ = open(flows, ids[0], 1)
        flows.judge(ids[1])
        #expect(flows.lookThrough().map(\.item) == [1])
        #expect(flows.open(ids[1], 2, peer: nil, now: 0, date: date, clock: 0).0 == .stale && open(flows, ids[1], 2).0 == .open)
    }

    @Test func manyThatMakeRoomComeWithTheirItems() {
        let flows = OpenFlows<Int, Int>(capacity: 200), ids = (0..<200).map { _ in UUID() }
        for (item, id) in ids.enumerated() { _ = open(flows, id, item) }
        #expect(flows.cut(ids[0]) == 0 && flows.cut(ids[0]) == nil)
        var gone: [(id: UUID, item: Int, tell: Bool)] = []
        for item in 200..<400 { gone += open(flows, UUID(), item, now: 10_000).gone }
        #expect(gone.count == 200 && gone.allSatisfy { ids[$0.item] == $0.id && $0.tell == ($0.item != 0) })
        #expect(flows.sizes.open == 200 && flows.kept == 200 && flows.all.allSatisfy { $0.item >= 200 })
    }

    @Test func aRouteFoundEarlyWaitsForTheFlowAndNoLonger() {
        let flows = OpenFlows<Int, Int>(routeLimit: 2), id = UUID()
        #expect(flows.noteRoute(id, route) == nil)
        flows.judge(id)
        #expect(!flows.postpone(id))
        _ = open(flows, id, 1)
        #expect(flows.takeRoute(id) == route && flows.takeRoute(id) == nil && flows.noteRoute(id, route) == 1)
        for ends in [{ flows.drop($0) != nil }, { flows.report($0, totalIn: 0, totalOut: 0, closing: true, now: 0, date: date) != nil }] as [(UUID) -> Bool] {
            let other = UUID()
            #expect(flows.noteRoute(other, route) == nil && !ends(other) && flows.takeRoute(other) == nil)
        }
        let many = (0..<3).map { _ in UUID() }
        for other in many { _ = flows.noteRoute(other, route) }
        #expect(many.map { flows.takeRoute($0) != nil } == [false, false, true])
    }

    @Test(arguments: [1, 4.9, 5.1, 30]) func anIdUsedAgainStaysUntilItsOwnEnd(later: TimeInterval) {
        let flows = OpenFlows<Int, Int>(), id = UUID()
        func report(closing: Bool, at now: TimeInterval) -> OpenFlows<Int, Int>.Report? { flows.report(id, totalIn: 7, totalOut: 0, closing: closing, now: now, date: date) }
        _ = open(flows, id, 1)
        #expect(report(closing: true, at: 0)?.ends == true)
        #expect(open(flows, id, 2, now: later).0 == .open)
        #expect(report(closing: false, at: later + 6)?.received == 7)
        #expect(flows.all.map(\.item) == [2] && flows.mayPass(id) && flows.cut(id) == 2 && !flows.mayPass(id) && flows.isCut(id))
        #expect(report(closing: true, at: later + 7)?.ends == false && flows.isCut(id))
    }

    @Test func manyThatEndTogetherAllGoWithTheirNotes() {
        let flows = OpenFlows<Int, Int>(capacity: 8_000, routeLimit: 8_000), ids = (0..<1_300).map { _ in UUID() }
        for (item, id) in ids.enumerated() {
            _ = open(flows, id, item)
            _ = flows.report(id, totalIn: 0, totalOut: 0, closing: true, now: 0, date: date)
            _ = flows.noteRoute(id, route)
        }
        #expect(ids.allSatisfy(flows.isKept))
        _ = flows.report(UUID(), totalIn: 0, totalOut: 0, closing: false, now: 60, date: date)
        #expect(flows.kept == 0 && !ids.contains(where: flows.isKept))
    }

    @Test func aFlowThatMakesRoomTakesItsRouteNoteAlong() {
        let flows = OpenFlows<Int, Int>(capacity: 8), ids = (0..<8).map { _ in UUID() }
        for id in ids { _ = flows.noteRoute(id, route) }
        for (item, id) in ids.enumerated() { _ = open(flows, id, item) }
        #expect(open(flows, UUID(), 8, now: 10_000).gone.map(\.id).allSatisfy { flows.takeRoute($0) == nil && !flows.isKept($0) })
        #expect(ids.count { flows.takeRoute($0) != nil } == 7)
    }

    @Test func aClosedFlowIsRememberedForAWhileOnly() {
        let flows = OpenFlows<Int, Int>(closedLimit: 2), ids = (0..<4).map { _ in UUID() }
        for (item, id) in ids.enumerated() {
            _ = open(flows, id, item)
            let last = flows.report(id, totalIn: 5, totalOut: 0, closing: true, now: 0, date: date)
            #expect(last?.item == item && last?.ends == true && last?.received == 5 && !flows.isOpen(id))
        }
        #expect(flows.kept <= 3)
        _ = flows.report(UUID(), totalIn: 0, totalOut: 0, closing: false, now: 3_600, date: date)
        #expect(flows.kept == 0)
    }

    @Test func totalsBeyondWhatFitsAreNoCrash() {
        let flows = OpenFlows<Int, Int>(), id = UUID()
        _ = open(flows, id, 1)
        flows.start(id, now: 0, outbound: true)
        _ = flows.pass(id, offset: .max, count: .max, outbound: true, now: 0)
        _ = flows.pass(id, offset: -1, count: -1, outbound: false, now: 0)
        #expect(flows.report(id, totalIn: .max, totalOut: .max, closing: true, now: -1, date: date)?.ends == true)
    }

    @Test func whatWasReadGoesWithItsReader() {
        let ends: [(OpenFlows<Int, Int>, UUID) -> Void] = [
            { $0.endInspection($1); _ = $0.nameWasRead($1, ServerNameReader(), needsMore: false) }, { _ = $0.cut($1) }, { $0.drop($1) }, { $0.drop($1, hadData: true) },
            { _ = $0.report($1, totalIn: 0, totalOut: 0, closing: true, now: 0, date: Date()) }, { $0.judge($1); _ = $0.open($1, 2, peer: nil, now: 0, date: Date(), clock: 0) },
            { flows, _ in for _ in 0..<9 { flows.judge(UUID()); let id = UUID(); flows.judge(id); _ = flows.open(id, 2, peer: nil, now: 900, date: Date(), clock: 0) } }
        ]
        for end in ends {
            let flows = OpenFlows<Int, Int>(capacity: 2), id = UUID()
            #expect(!flows.inspect(id, readsName: true) && flows.keptReadings == 0)
            _ = open(flows, id, 1)
            flows.readName(id)
            #expect(flows.nameReader(of: id)?.item == 1 && flows.look(id, offset: 0, count: 1, outbound: true, now: 0) == .serverName)
            #expect(flows.inspect(id, readsName: true) && flows.inspection(of: id)?.readsName == true)
            #expect(flows.look(id, offset: 0, count: 1, outbound: false, now: 0) == .inspection && flows.keptReadings == 2 && flows.sizes.read == 1)
            end(flows, id)
            #expect(flows.keptReadings == 0 && flows.inspection(of: id) == nil && flows.nameReader(of: id) == nil && flows.sizes.read == 0)
        }
    }

    @Test func aNameThatComesInPartsIsPutTogetherAndDenied() {
        let hello = ServerNameSnifferTests.hello("ads.example.com"), flows = OpenFlows<Int, Int>(), id = UUID()
        _ = open(flows, id, 1)
        flows.readName(id)
        var results: [ServerNameSniffer.Result] = []
        for part in [0..<3, 3..<40, 40..<hello.count] {
            #expect(flows.look(id, offset: part.lowerBound, count: part.count, outbound: true, now: 0) == .serverName)
            guard var (_, reader) = flows.nameReader(of: id) else { Issue.record("nobody reads \(part)"); return }
            results.append(reader.read(Array(hello[part]), at: part.lowerBound))
            let needsMore = part.upperBound < hello.count
            #expect(flows.nameWasRead(id, reader, needsMore: needsMore) == needsMore)
        }
        #expect(results == [.needsBytes(5), .needsBytes(hello.count), .name("ads.example.com")] && flows.keptReadings == 0)
        guard case .name(let name)? = results.last else { return }
        let request = ConnectionRequest(app: Fx.req().app, host: nil, ip: "203.0.113.9", port: 443)
        let rules = RuleEngine(.init(rules: [Fx.rule(.allow), Fx.rule(.deny, server: .domain("example.com"))], groups: [Fx.group]))
        #expect(ServerNameSniffer.denial(of: request, named: name, engine: rules)?.action == .deny)
    }

    @Test func eachAnswerOfTheLibraryIsUnderstood() {
        let flows = OpenFlows<Int, Int>(inspected: 1), id = UUID(), look = { flows.look(id, offset: .min, count: .max, outbound: $0, now: .nan) }
        #expect(look(true) == .rest && flows.rest(id, relays: false) == .allow)
        flows.judge(id)
        #expect(!flows.postpone(id) && look(false) == .judgement && flows.readers(of: id) == .judged && look(false) == .step(.pass(.max)) && look(true) == .step(.pass(.max)))
        _ = open(flows, id, 1)
        flows.readLookups(id)
        #expect(look(true) == .lookup && flows.rest(id, relays: false) == .passAndReadAll)
        flows.asked(id, DNSQuery(id: 1, name: "a.example"))
        #expect(!flows.isAnswer(id, 1, name: "b.example") && flows.isAnswer(id, 1, name: "a.example") && !flows.isAnswer(id, 1, name: ""))
        #expect(flows.admit(id, clock: 1) && flows.rest(id, relays: false) == .passAndReadAll)
        #expect(flows.readers(of: id) == .lookup)
        flows.drop(id, hadData: true)
        #expect(look(true) == .step(.drop) && flows.rest(id, relays: true) == .refused && flows.readers(of: id) == .refused)
        _ = open(flows, id, 1)
        flows.start(id, now: 0, outbound: true)
        #expect(flows.look(id, offset: 0, count: 1, outbound: true, now: 0) == .step(.pass(16_384)) && flows.look(id, offset: 0, count: 1, outbound: true, now: 11) == .step(.letGo))
        #expect(flows.inspect(id, readsName: false) && flows.inspection(of: id)?.readsName == false)
    }

    @Test func aFlowTheProxyHasToTakeCrossesTheBoundary() {
        let flows = OpenFlows<Int, Int>(), ids = (0..<3).map { _ in UUID() }, unopened = UUID()
        for (item, id) in ids.enumerated() {
            flows.judge(id)
            #expect(flows.admit(id, clock: 10) && flows.awaitsProxy(id))
            #expect(flows.open(id, item, peer: nil, now: 0, date: date, clock: 20).0 == .open)
        }
        #expect(flows.admit(unopened, clock: 10) && flows.sizes.awaitingProxy == 4)
        #expect(flows.rest(ids[0], relays: false) == .passAndWatch && flows.proxyTakes(ids[0]) && !flows.proxyTakes(ids[0]) && flows.rest(ids[0], relays: false) == .allow)
        #expect(flows.overdue(clock: 21.9).isEmpty)
        let late = flows.overdue(clock: 22)
        #expect(Set(late.map(\.id)) == Set(ids[1...]) && late.allSatisfy { ids[$0.item] == $0.id } && flows.readers(of: ids[1]) == .late)
        #expect(flows.rest(ids[1], relays: false) == .drop && flows.rest(ids[1], relays: true) == .allow)
        flows.clearLate(ids[1])
        #expect(flows.rest(ids[1], relays: false) == .allow && flows.hasAdmissions)
        #expect(flows.overdue(clock: 10 + TimeInterval(FilterConfiguration.alertTimeouts.upperBound)).isEmpty && flows.awaitsProxy(unopened))
        flows.forgetAdmission(unopened)
        #expect(!flows.hasAdmissions && !flows.proxyDeclines(unopened, clock: 30) && flows.hasAdmissions && !flows.admit(unopened, clock: 30))
        #expect(flows.admit(unopened, clock: 30) && flows.proxyDeclines(unopened, clock: 30) && !flows.hasAdmissions)
        let first = AdmissionClock.now, second = AdmissionClock.now
        #expect(first > 0 && second >= first)
    }
}
