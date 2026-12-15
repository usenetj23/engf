import Foundation
import Testing
@testable import ENGFCore

private final class Clock: @unchecked Sendable {
    private let lock = NSLock(); private var now = Date(timeIntervalSince1970: 1_000_000)
    func get() -> Date { lock.withLock { now } }
    func advance(_ seconds: TimeInterval) { lock.withLock { now = now.addingTimeInterval(seconds) } }
}

private final class Upstream: DNSQueryTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var asked = 0
    private var gate: [CheckedContinuation<Void, Never>] = []
    private var held = false
    var reply: @Sendable (Data) -> Data
    init(reply: @escaping @Sendable (Data) -> Data) { self.reply = reply }
    var count: Int { lock.withLock { asked } }
    func hold() { lock.withLock { held = true } }
    func release() { let waiting = lock.withLock { () -> [CheckedContinuation<Void, Never>] in held = false; defer { gate = [] }; return gate }; waiting.forEach { $0.resume() } }
    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        lock.withLock { asked += 1 }
        await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
            let resume = lock.withLock { () -> Bool in if held { gate.append(c); return false }; return true }
            if resume { c.resume() }
        }
        return reply(query)
    }
}

private func name(_ n: String) -> [UInt8] { n.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0] }

private func query(_ host: String, id: UInt16 = 0x1234, type: UInt16 = 1, flags: UInt16 = 0x0100) -> Data {
    Data([UInt8(id >> 8), UInt8(id & 0xFF), UInt8(flags >> 8), UInt8(flags & 0xFF), 0, 1, 0, 0, 0, 0, 0, 0] + name(host) + [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1])
}

private func reply(to query: Data, rcode: UInt8 = 0, ttl: UInt32 = 300, answers: Int = 1, soaTTL: UInt32? = nil, soaMinimum: UInt32 = 60) -> Data {
    var b = Array(query)
    b[2] = 0x81; b[3] = 0x80 | rcode
    b[7] = UInt8(answers)
    if soaTTL != nil { b[9] = 1 }
    func u32(_ v: UInt32) -> [UInt8] { [UInt8(v >> 24), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)] }
    for _ in 0..<answers { b += [0xC0, 0x0C, 0, 1, 0, 1] + u32(ttl) + [0, 4, 192, 0, 2, 1] }
    if let soaTTL {
        let rdata = [0xC0, 0x0C, 0xC0, 0x0C] + u32(1) + u32(2) + u32(3) + u32(4) + u32(soaMinimum)
        b += [0xC0, 0x0C, 0, 6, 0, 1] + u32(soaTTL) + [0, UInt8(rdata.count)] + rdata.map { UInt8($0) }
    }
    return Data(b)
}

private func ttls(_ response: Data) -> [UInt32] {
    DNSResponseWire.summary([UInt8](response))?.ttlOffsets.map { o in response.dropFirst(o).prefix(4).reduce(0) { $0 << 8 | UInt32($1) } } ?? []
}

@Suite("DNS response cache") struct DNSResponseCacheTests {
    private func setup(limits: DNSResponseCache.Limits = .init(), _ make: @escaping @Sendable (Data) -> Data = { reply(to: $0) }) throws
        -> (engine: DNSProxyEngine, upstream: Upstream, clock: Clock) {
        let clock = Clock(), upstream = Upstream(reply: make)
        let engine = DNSProxyEngine(transport: upstream, clock: { clock.get() }, cache: DNSResponseCache(limits: limits, clock: { clock.get() }))
        return (engine, upstream, clock)
    }
    private func ask(_ engine: DNSProxyEngine, _ q: Data, app: String? = nil) async -> Data? {
        await engine.resolve(q, originalHost: "192.0.2.53", originalPort: 53, application: app)
    }

    @Test func aSecondQueryIsServedFromTheCacheWithItsOwnIDAndAgedTTL() async throws {
        let (engine, upstream, clock) = try setup()
        let first = try #require(await ask(engine, query("example.com", id: 1)))
        clock.advance(100)
        let second = try #require(await ask(engine, query("example.com", id: 2)))
        #expect(upstream.count == 1)
        #expect(second[0] == 0 && second[1] == 2 && first[1] == 1)
        #expect(ttls(first) == [300] && ttls(second) == [200])
        let snapshot = engine.queryLog.snapshot()
        #expect(snapshot.cache == DNSCacheCounts(hits: 1, coalesced: 0))
        #expect(snapshot.entries.last?.result == .cached)
    }

    @Test func aReplyToAnotherQuestionIsNotKept() async throws {
        let (engine, upstream, _) = try setup { reply(to: query("evil.example", id: UInt16($0[0]) << 8 | UInt16($0[1]))) }
        _ = await ask(engine, query("example.com", id: 1))
        _ = await ask(engine, query("example.com", id: 2))
        #expect(upstream.count == 2)
        #expect(DNSResponseWire.answers(Array(reply(to: query("Example.COM"))), query: Array(query("example.com"))))
        #expect(!DNSResponseWire.answers(Array(reply(to: query("example.com", type: 28))), query: Array(query("example.com"))))
    }

    @Test func aReplyExpiresAfterTheShortestAnswerTTL() async throws {
        let (engine, upstream, clock) = try setup { reply(to: $0, ttl: 30) }
        _ = await ask(engine, query("a.example")); clock.advance(29); _ = await ask(engine, query("a.example"))
        #expect(upstream.count == 1)
        clock.advance(2); _ = await ask(engine, query("a.example"))
        #expect(upstream.count == 2)
    }

    @Test func theTTLIsCapped() async throws {
        let (engine, upstream, clock) = try setup { reply(to: $0, ttl: 86_400) }
        let first = try #require(await ask(engine, query("long.example")))
        #expect(ttls(first) == [86_400])
        clock.advance(3_599); let hit = try #require(await ask(engine, query("long.example")))
        #expect(upstream.count == 1 && ttls(hit) == [1])
        clock.advance(2); _ = await ask(engine, query("long.example"))
        #expect(upstream.count == 2)
    }

    @Test func zeroTTLTruncatedAndServerFailuresAreNotKept() async throws {
        let (engine, upstream, _) = try setup { q in
            let host = DNSMessage.query(in: q)?.name ?? ""
            switch host {
            case "zero.example": return reply(to: q, ttl: 0)
            case "fail.example": return reply(to: q, rcode: 2)
            default: var r = reply(to: q); r[2] |= 0x02; return r
            }
        }
        for h in ["zero.example", "fail.example", "truncated.example"] { _ = await ask(engine, query(h)); _ = await ask(engine, query(h)) }
        #expect(upstream.count == 6)
    }

    @Test func negativeAnswersAreKeptForTheSOALifetimeUnderTheirOwnCap() async throws {
        let (engine, upstream, clock) = try setup { q in
            DNSMessage.query(in: q)?.name == "slow.example" ? reply(to: q, rcode: 3, answers: 0, soaTTL: 86_400, soaMinimum: 86_400)
                : reply(to: q, rcode: 3, answers: 0, soaTTL: 600, soaMinimum: 20)
        }
        _ = await ask(engine, query("gone.example")); clock.advance(19); _ = await ask(engine, query("gone.example"))
        #expect(upstream.count == 1)
        clock.advance(2); _ = await ask(engine, query("gone.example"))
        #expect(upstream.count == 2)
        _ = await ask(engine, query("slow.example")); clock.advance(899); _ = await ask(engine, query("slow.example"))
        #expect(upstream.count == 3)
        clock.advance(2); _ = await ask(engine, query("slow.example"))
        #expect(upstream.count == 4)
    }

    @Test func aNegativeAnswerWithoutSOAIsNotKept() async throws {
        let (engine, upstream, _) = try setup { reply(to: $0, rcode: 3, answers: 0) }
        _ = await ask(engine, query("x.example")); _ = await ask(engine, query("x.example"))
        #expect(upstream.count == 2)
    }

    @Test func identicalQueriesInFlightAreMergedIntoOne() async throws {
        let (engine, upstream, _) = try setup()
        upstream.hold()
        async let a = ask(engine, query("busy.example", id: 10)), b = ask(engine, query("busy.example", id: 11)), c = ask(engine, query("busy.example", id: 12))
        while upstream.count == 0 { await Task.yield() }
        try await Task.sleep(for: .milliseconds(100))
        upstream.release()
        let replies = try await [#require(a), #require(b), #require(c)]
        #expect(upstream.count == 1)
        #expect(replies.map { Int($0[1]) } == [10, 11, 12])
        #expect(engine.queryLog.snapshot().cache == DNSCacheCounts(hits: 0, coalesced: 2))
    }

    @Test func queriesThatDifferInAnythingAreNotMerged() async throws {
        let (engine, upstream, _) = try setup()
        let variants = [query("a.example"), query("A.example"), query("a.example", type: 28), query("a.example", flags: 0x0110)]
        for v in variants { _ = await ask(engine, v) }
        #expect(upstream.count == 4)
        let (own, ownUpstream, _) = try setup()
        own.update(DNSProxySettings(upstream: "198.51.100.1", applicationResolvers: ["org.example.app 203.0.113.9"]))
        _ = await ask(own, query("a.example")); _ = await ask(own, query("a.example", id: 5), app: "org.example.app")
        #expect(ownUpstream.count == 2)
    }

    @Test func aConfigurationChangeDropsCachedRepliesAndThoseStillInFlight() async throws {
        let (engine, upstream, _) = try setup()
        _ = await ask(engine, query("a.example"))
        engine.update(DNSProxySettings(blockedSuffixes: ["b.example"]))
        _ = await ask(engine, query("a.example"))
        #expect(upstream.count == 2)
        upstream.hold()
        async let late = ask(engine, query("late.example"))
        while upstream.count < 3 { await Task.yield() }
        engine.invalidateCache()
        upstream.release()
        _ = await late
        _ = await ask(engine, query("late.example"))
        #expect(upstream.count == 4)
    }

    @Test func blockedNamesAreNeverServedFromTheCacheAfterTheyAreBlocked() async throws {
        let (engine, _, _) = try setup()
        _ = await ask(engine, query("ads.example"))
        engine.update(DNSProxySettings(blockedSuffixes: ["ads.example"]))
        let answer = try #require(await ask(engine, query("ads.example")))
        #expect(answer[3] & 0x0F == 3)
    }

    @Test func entryAndByteBoundsHoldAndTheLeastRecentlyUsedGoFirst() async throws {
        var limits = DNSResponseCache.Limits(); limits.maximumEntries = 10
        let (engine, upstream, _) = try setup(limits: limits)
        for i in 0..<10 { _ = await ask(engine, query("n\(i).example")) }
        _ = await ask(engine, query("n0.example"))
        _ = await ask(engine, query("extra.example"))
        #expect(upstream.count == 11)
        _ = await ask(engine, query("n0.example")); #expect(upstream.count == 11)
        _ = await ask(engine, query("n1.example")); #expect(upstream.count == 12)

        var tight = DNSResponseCache.Limits(); tight.maximumBytes = 200
        let cache = DNSResponseCache(limits: tight)
        for i in 0..<20 {
            let q = query("b\(i).example")
            let key = try #require(cache.key(scope: "s", query: q))
            _ = await cache.coalesce(key) { DNSForwardResult(response: reply(to: q), answeredBy: nil, attempted: []) }
        }
        #expect(cache.byteCount <= 200 && cache.count > 0 && cache.count < 20)
    }
}
