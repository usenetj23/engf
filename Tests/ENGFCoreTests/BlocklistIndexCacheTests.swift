import Foundation
import Testing
@testable import ENGFCore

@Suite("One blocklist index per content") struct BlocklistIndexCacheTests {
    private func list(_ host: String, at t: TimeInterval = 0) -> Blocklist {
        var l = Blocklist(name: host, source: .imported(path: "\(host).txt"), entries: [BlocklistEntry(host)!])
        l.updatedAt = Date(timeIntervalSince1970: t)
        return l
    }

    @Test func readersOfTheSameListsShareOneIndex() {
        let cache = BlocklistIndexCache()
        let lists = [list("ads.example")]
        let a = cache.index(for: lists), b = cache.index(for: lists)
        #expect(a === b)
        #expect(cache.buildCount == 1)
    }

    @Test func aChangeOfContentBuildsOneNewIndex() {
        let cache = BlocklistIndexCache()
        var l = list("ads.example")
        let first = cache.index(for: [l])
        l.entries = [BlocklistEntry("track.example")!]
        l.updatedAt = l.updatedAt.addingTimeInterval(1)
        let second = cache.index(for: [l]), again = cache.index(for: [l])
        #expect(first !== second && second === again)
        #expect(cache.buildCount == 2)
        #expect(second.match(host: "track.example", ip: nil) != nil)
    }

    @Test func enginesAndReadersShareTheProcessWideIndex() {
        let l = list("shared-\(UUID().uuidString.prefix(6).lowercased()).example")
        let before = BlocklistIndexCache.shared.buildCount
        let config = RuleEngine.Configuration(blocklists: [l])
        let engine = RuleEngine(config)
        let reader = BlocklistIndexCache.shared.index(for: [l])
        let rebuilt = RuleEngine(config)
        #expect(engine.blocklistIndex(ifBuiltFrom: [l.version]) === reader)
        #expect(rebuilt.blocklistIndex(ifBuiltFrom: [l.version]) === reader)
        #expect(BlocklistIndexCache.shared.buildCount - before == 1)
    }

    @Test func anIndexNobodyHoldsIsFreed() {
        let cache = BlocklistIndexCache()
        let l = list("ads.example")
        weak var gone: BlocklistIndex?
        do { let i = cache.index(for: [l]); gone = i }
        #expect(gone == nil)
        _ = cache.index(for: [l])
        #expect(cache.buildCount == 2)
    }

    @Test func theImpactReviewBuildsOnlyTheIndexAfter() {
        let old = [BlocklistEntry("ads.example")!], new = old + [BlocklistEntry("new.example")!]
        let l = Blocklist(name: "L", source: .imported(path: "l.txt"), entries: old)
        let cache = BlocklistIndexCache()
        let before = cache.index(for: [l])
        let log = [LogEntry(at: Date(), appID: "a", appName: "A", action: .allow, host: "new.example", ip: "", port: 443,
                            transport: .tcp, direction: .outgoing, interface: "en0", country: "", reason: "")]
        let impact = BlocklistImpact.newlyBlocked(before: before, old: old, new: new, log: log)
        #expect(impact.first?.connections == 1)
        #expect(cache.buildCount == 1)
    }
}
