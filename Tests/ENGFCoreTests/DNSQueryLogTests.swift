import Foundation
import Testing
@testable import ENGFCore

@Suite("DNS query log") struct DNSQueryLogTests {
    private static func query(_ name: String) -> Data {
        var bytes: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") { bytes.append(UInt8(label.utf8.count)); bytes.append(contentsOf: label.utf8) }
        bytes.append(contentsOf: [0, 0, 1, 0, 1])
        return Data(bytes)
    }

    private let cloudflare = DNSUpstream(.dot(host: "1.1.1.1", port: 853), label: "Cloudflare")!
    private let quad9 = DNSUpstream(.doh(url: "https://dns.quad9.net/dns-query?secret=abc"))!
    private let plain = DNSUpstream(.plain(host: "192.168.1.1", port: 53))!
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func event(_ outcome: ResolvedQuery.Outcome, name: String? = "example.com", type: DNSRecordType? = .a) -> ResolvedQuery {
        ResolvedQuery(name: name, qtype: type, outcome: outcome)
    }

    @Test func aForwardedQueryIsAnsweredByItsResolver() {
        let log = DNSQueryLog()
        log.record(event(.forwarded(upstream: cloudflare)), application: "com.apple.Safari", milliseconds: 12, at: now)
        let snapshot = log.snapshot()
        #expect(snapshot.entries.count == 1)
        let entry = snapshot.entries[0]
        #expect(entry.name == "example.com" && entry.type == "A" && entry.result == .answered)
        #expect(entry.resolver == "Cloudflare (DoT 1.1.1.1)" && entry.application == "com.apple.Safari" && entry.milliseconds == 12)
        #expect(snapshot.resolvers == [DNSResolverCount(resolver: "Cloudflare (DoT 1.1.1.1)", answered: 1, failed: 0, totalMilliseconds: 12)])
    }

    @Test func aResolversAddressPathIsNotShown() {
        let log = DNSQueryLog()
        log.record(event(.forwarded(upstream: quad9)), application: nil, milliseconds: 5, at: now)
        #expect(log.snapshot().entries[0].resolver == "DoH dns.quad9.net")
    }

    @Test func everyResolverThatFailedCountsAFailure() {
        let log = DNSQueryLog()
        log.record(event(.upstreamFailed(attempted: [cloudflare, plain])), application: nil, milliseconds: 2000, at: now)
        let counts = Dictionary(uniqueKeysWithValues: log.snapshot().resolvers.map { ($0.resolver, $0) })
        #expect(counts["Cloudflare (DoT 1.1.1.1)"]?.failed == 1 && counts["UDP 192.168.1.1"]?.failed == 1)
        #expect(log.snapshot().entries[0].result == .failed)
    }

    @Test func localAnswersHaveNoResolver() {
        let log = DNSQueryLog()
        log.record(event(.answeredBlocked(matched: "ads.example")), application: nil, milliseconds: 0, at: now)
        log.record(event(.answeredOverride), application: nil, milliseconds: 0, at: now)
        let results = log.snapshot().entries.map(\.result)
        #expect(results == [.blocked, .overridden])
        #expect(log.snapshot().entries.allSatisfy { $0.resolver == nil } && log.snapshot().resolvers.isEmpty)
    }

    @Test func theOldestEntriesGoFirstButTheCountsKeepEverything() {
        let log = DNSQueryLog(capacity: 3)
        for index in 0..<5 { log.record(event(.forwarded(upstream: plain), name: "n\(index).example"), application: nil, milliseconds: 10, at: now) }
        let snapshot = log.snapshot()
        #expect(snapshot.entries.map(\.name) == ["n2.example", "n3.example", "n4.example"])
        #expect(snapshot.resolvers.first?.answered == 5)
    }

    @Test func clearingEmptiesBoth() {
        let log = DNSQueryLog()
        log.record(event(.forwarded(upstream: plain)), application: nil, milliseconds: 1, at: now)
        log.clear()
        #expect(log.snapshot() == DNSLogSnapshot(entries: [], resolvers: []))
    }

    @Test func malformedAndIgnoredQueriesAreHandledWithoutAName() {
        let log = DNSQueryLog()
        log.record(event(.malformed(reason: "short"), name: nil, type: nil), application: nil, milliseconds: 0, at: now)
        log.record(event(.ignored, name: nil, type: nil), application: nil, milliseconds: 0, at: now)
        let entries = log.snapshot().entries
        #expect(entries.count == 1 && entries[0].result == .refused && entries[0].name.isEmpty)
    }

    @Test func theAverageTimeIsPerAnsweredQuery() {
        let count = DNSResolverCount(resolver: "x", answered: 4, failed: 1, totalMilliseconds: 80)
        #expect(count.averageMilliseconds == 20)
        #expect(DNSResolverCount(resolver: "x", answered: 0, failed: 2, totalMilliseconds: 0).averageMilliseconds == nil)
    }

    @Test func theSnapshotCrossesTheWire() throws {
        let log = DNSQueryLog()
        log.record(event(.forwarded(upstream: cloudflare)), application: "a", milliseconds: 7, at: now)
        let snapshot = log.snapshot()
        let data = try #require(FilterIPC.encode(snapshot))
        #expect(FilterIPC.decode(DNSLogSnapshot.self, from: data) == snapshot)
    }

    @Test func theEngineRecordsWhatItAnswers() async {
        let engine = DNSProxyEngine()
        engine.update(DNSProxySettings(blockedSuffixes: ["blocked.example"]))
        let query = Self.query("ads.blocked.example")
        _ = await engine.resolve(query, originalHost: "192.0.2.1", originalPort: 53, application: "com.example.app")
        let entries = engine.queryLog.snapshot().entries
        #expect(entries.count == 1 && entries[0].result == .blocked && entries[0].application == "com.example.app")
    }
}
