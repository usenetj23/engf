import Foundation
import Testing
import Darwin
@testable import ENGFCore

private func names(_ count: Int, prefix: String = "host") -> [String] { (0..<count).map { "\(prefix)\($0).example\($0 % 977).test" } }

private func list(_ hosts: [String], domains: [String] = []) -> Blocklist {
    Blocklist(name: "L", source: .imported(path: "l.txt"),
              entries: hosts.compactMap { BlocklistEntry($0) } + domains.compactMap { BlocklistEntry("*." + $0) })
}

@Suite("Binary Fuse filter") struct BinaryFuseFilterTests {
    @Test func hasNoFalseNegatives() throws {
        let keys = names(200_000).map { BinaryFuseFilter.key(.host, $0) }
        let filter = try #require(BinaryFuseFilter(keys: keys))
        #expect(keys.allSatisfy(filter.mayContain))
    }

    @Test func falsePositivesStayNearOneIn256AndMemoryNearNineBitsPerKey() throws {
        let filter = try #require(BinaryFuseFilter(keys: names(100_000).map { BinaryFuseFilter.key(.host, $0) }))
        let absent = names(200_000, prefix: "absent").filter { _ in true }
        let positives = absent.filter { filter.mayContain(BinaryFuseFilter.key(.host, $0)) }.count
        #expect(Double(positives) / Double(absent.count) < 0.01)
        #expect(Double(filter.byteCount) / 100_000 < 1.3)
    }

    @Test func constructionIsDeterministicAndSeeded() throws {
        let keys = names(5_000).map { BinaryFuseFilter.key(.domain, $0) }
        let a = try #require(BinaryFuseFilter(keys: keys, seed: 7)), b = try #require(BinaryFuseFilter(keys: keys.reversed(), seed: 7))
        let c = try #require(BinaryFuseFilter(keys: keys, seed: 8))
        #expect(a.fingerprints == b.fingerprints && a.seed == b.seed)
        #expect(a.seed != c.seed)
    }

    @Test func duplicatesAreHarmlessAndSmallSetsWork() throws {
        let keys = [1, 2, 3, 3, 3, 42].map { UInt64($0) }
        let filter = try #require(BinaryFuseFilter(keys: keys))
        #expect(keys.allSatisfy(filter.mayContain))
        #expect(BinaryFuseFilter(keys: []) == nil)
    }

    @Test func constructionFailureIsBoundedAndReturnsNil() {
        #expect(BinaryFuseFilter(keys: names(1_000).map { BinaryFuseFilter.key(.host, $0) }, attemptLimit: 0) == nil)
    }

    @Test func hostAndDomainOfTheSameNameAreDifferentKeys() {
        #expect(BinaryFuseFilter.key(.host, "ads.example") != BinaryFuseFilter.key(.domain, "ads.example"))
    }
}

@Suite("Blocklist index with a filter") struct BlocklistFilterIndexTests {
    private let hosts = names(3_000), domains = names(2_000, prefix: "dom")

    @Test func givesTheSameVerdictsAsTheExactTablesAlone() {
        let l = list(hosts, domains: domains)
        let filtered = BlocklistIndex(lists: [l], filterThreshold: 10), exact = BlocklistIndex(lists: [l], filterThreshold: .max)
        #expect(filtered.filterBytes > 0 && exact.filterBytes == 0)
        var probes = hosts + domains.map { "www.deep." + $0 } + domains + names(3_000, prefix: "miss") + ["", ".", "a..b", "localhost", "example.test", "x.y.z.w.v"]
        probes += hosts.prefix(50).map { "." + $0 } + hosts.prefix(50).map { $0 + "." }
        for p in probes { #expect(filtered.match(host: p, ip: nil) == exact.match(host: p, ip: nil), "\(p)") }
        #expect(filtered.match(host: hosts[17], ip: nil) != nil)
        #expect(filtered.match(host: "a.b." + domains[5], ip: nil)?.specificity == exact.match(host: "a.b." + domains[5], ip: nil)?.specificity)
    }

    @Test func aFilterHitIsConfirmedAgainstTheExactSetSoAFalsePositiveBlocksNothing() throws {
        let l = list(hosts)
        let index = BlocklistIndex(lists: [l], filterThreshold: 10)
        let twin = try #require(BinaryFuseFilter(keys: hosts.map { BinaryFuseFilter.key(.host, DomainName.normalize($0)) }))
        let wrong = (0..<400_000).lazy.map { "absent\($0).fp.test" }.filter { twin.mayContain(BinaryFuseFilter.key(.host, $0)) }.prefix(20)
        #expect(wrong.count == 20)
        for name in wrong { #expect(index.match(host: name, ip: nil) == nil) }
    }

    @Test func aFailedConstructionFallsBackToTheExactSet() {
        let l = list(hosts)
        let index = BlocklistIndex(lists: [l], filterThreshold: 10, filterAttempts: 0)
        #expect(index.filterBytes == 0)
        #expect(index.match(host: hosts[3], ip: nil) != nil)
        #expect(index.match(host: "nothing.test", ip: nil) == nil)
    }

    @Test func smallListsGetNoFilter() {
        #expect(BlocklistIndex(lists: [list(names(100))]).filterBytes == 0)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"))
    func BlocklistFilterBenchmark() {
        func heap() -> Int { var s = malloc_statistics_t(); malloc_zone_statistics(nil, &s); return s.size_in_use }
        let all = (0..<1_000_000).map { "h\($0).z\($0 % 5_003).bench.test" }
        let l = list(Array(all[..<700_000]), domains: (0..<300_000).map { "d\($0).wild\($0 % 997).test" })
        let hit = Array(all[..<2_000]) + (0..<2_000).map { "a.b.d\($0).wild\($0 % 997).test" }
        let miss = (0..<4_000).map { "www.cdn\($0).site\($0 % 331).example.org" }
        func run(_ label: String, _ threshold: Int) {
            let before = heap()
            let start = Date()
            let index = BlocklistIndex(lists: [l], filterThreshold: threshold)
            let build = Date().timeIntervalSince(start)
            let bytes = heap() - before
            func time(_ probes: [String]) -> Double {
                let t = Date(); var found = 0
                for _ in 0..<50 { for p in probes where index.match(host: p, ip: nil) != nil { found += 1 } }
                return Date().timeIntervalSince(t) / Double(50 * probes.count) * 1e9 + Double(found & 0)
            }
            print("BENCH \(label): heap \(bytes / 1_048_576) MiB (filter \(index.filterBytes / 1024) KiB), build \(String(format: "%.2f", build)) s, hit \(Int(time(hit))) ns, miss \(Int(time(miss))) ns")
        }
        run("exact only", .max)
        run("with filter", 10)
    }
}
