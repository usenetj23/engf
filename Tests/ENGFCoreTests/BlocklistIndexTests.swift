import Foundation
import Testing
@testable import ENGFCore

private func names(_ count: Int, prefix: String = "host") -> [String] { (0..<count).map { "\(prefix)\($0).z\($0 % 997).test" } }

private func list(_ values: [String]) -> Blocklist {
    Blocklist(name: "l", source: .imported(path: "/l"), entries: values.compactMap(BlocklistEntry.init))
}

private struct PlainIndex {
    private var hosts: [String: (UUID, String)] = [:], domains: [String: (UUID, String)] = [:]
    private var addresses: [IPAddress: (UUID, String)] = [:], ranges: [(CIDR, (UUID, String))] = []

    init(_ lists: [Blocklist]) {
        for list in lists {
            for entry in list.entries {
                let source = (list.id, entry.value)
                switch entry.kind {
                case .host: hosts[entry.value] = hosts[entry.value] ?? source
                case .domain: let name = String(entry.value.dropFirst(2)); domains[name] = domains[name] ?? source
                case .ip: if let ip = IPAddress(entry.value) { addresses[ip] = addresses[ip] ?? source }
                case .cidr: if let range = CIDR(entry.value) { ranges.append((range, source)) }
                case .url:
                    guard let host = URL(string: entry.value)?.host else { continue }
                    let bare = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                    if let ip = IPAddress(bare) { addresses[ip] = addresses[ip] ?? source } else {
                        let name = DomainName.normalize(host); hosts[name] = hosts[name] ?? source
                    }
                }
            }
        }
    }

    func match(host: String?, ip: String?) -> BlocklistIndex.Hit? {
        var found: [BlocklistIndex.Hit] = []
        func add(_ source: (UUID, String)?, _ rank: Int, _ detail: Int) {
            guard let source else { return }
            found.append(.init(listID: source.0, entry: source.1, specificity: Specificity(serverRank: rank, serverDetail: detail, portRank: 0, appRank: 0, extras: 0)))
        }
        if let host {
            let name = DomainName.normalize(host)
            add(hosts[name], 4, 0)
            var labels = name.split(separator: ".").map(String.init)
            while labels.count >= 2 { add(domains[labels.joined(separator: ".")], 3, labels.count); labels.removeFirst() }
        }
        if let ip = ip.flatMap(IPAddress.init), !(host != nil && SharedInfrastructure.isSharedAddress(ip)) {
            add(addresses[ip], 4, 0)
            for (range, source) in ranges where range.contains(ip) { add(source, 2, range.prefixLength) }
        }
        return found.reduce(nil) { best, hit in best.map { hit.specificity > $0.specificity ? hit : $0 } ?? hit }
    }
}

@Suite("Blocklist index") struct BlocklistIndexTests {
    @Test func givesTheVerdictsOfPlainTables() {
        let hosts = names(3_000), domains = names(2_000, prefix: "dom")
        let addresses = (0..<500).map { "198.51.\($0 % 7).\($0 % 250)" } + (0..<200).map { "2001:db8:\(String($0, radix: 16))::1" }
        let ranges = ["198.51.3.0/24", "198.51.0.0/16", "0.0.0.0/1", "2001:db8::/32", "203.0.113.128/25", "::/3", "10.0.0.1/32", "::ffff:198.51.5.0/120", "::ffff:0:0/96", "::ffff:198.51.6.0/24", "198.51.4.77/24"]
        let urls = (0..<300).map { "https://\(hosts[$0 * 7])/path/\($0)" } + ["http://203.0.113.9/x", "http://[2001:db8::99]/y", "https://only.url.test/z"]
        let lists = [list(urls), list(Array(hosts[..<1_800]) + ranges), list(hosts + domains.map { "*." + $0 } + addresses), list(["*.z5.test", "*.test.example"])]
        for lists in [lists, lists.reversed(), [list([])]] {
            let index = BlocklistIndex(lists: lists), plain = PlainIndex(lists)
            var probes: [String?] = hosts + domains.map { "www.deep." + $0 } + domains + names(3_000, prefix: "miss")
            probes += ["", ".", "a..b", "localhost", "example.test", "x.y.z5.test", "only.url.test", "x..z5.test", ".z5.test", "HOST5.Z5.test.", nil]
            probes += hosts.prefix(50).flatMap { ["." + $0, $0 + "."] }
            for probe in probes { #expect(index.match(host: probe, ip: nil) == plain.match(host: probe, ip: nil), "\(probe ?? "none")") }
            for ip in addresses + ["203.0.113.9", "203.0.113.200", "2001:db8::99", "2001:db8:ffff::2", "8.8.8.8", "200.1.1.1", "::ffff:198.51.3.4", "10.0.0.1", "no address", "140.82.112.3", "104.16.0.1"] {
                for host in [nil, "absent.test", hosts[9]] { #expect(index.match(host: host, ip: ip) == plain.match(host: host, ip: ip), "\(host ?? "none") \(ip)") }
            }
        }
    }

    @Test func leavesOutWhatTheCallerDoesNotAcceptAndFollowsItsRanking() {
        let a = list(["ads.example.com"]), b = list(["*.example.com"])
        let index = BlocklistIndex(lists: [a, b])
        #expect(index.match(host: "ads.example.com", ip: nil)?.listID == a.id)
        #expect(index.match(host: "ads.example.com", ip: nil, where: { $0.listID != a.id })?.listID == b.id)
        #expect(index.match(host: "ads.example.com", ip: nil, rank: { $0.listID == b.id ? 0 : 1 })?.listID == b.id)
        #expect(BlocklistIndex(lists: [list([])]).isEmpty && !index.isEmpty)
    }

    @Test func moreMatchesThanUsualAreAllSeen() {
        let l = list((8...30).map { "10.0.0.0/\($0)" })
        var seen = 0
        _ = BlocklistIndex(lists: [l]).match(host: nil, ip: "10.0.0.1", where: { _ in seen += 1; return false })
        #expect(seen == 23)
    }

    @Test func anIndexOutlivesTheListsItWasMadeFrom() {
        let index = BlocklistIndex(lists: [list(names(5_000))])
        #expect(index.match(host: "host4999.z\(4_999 % 997).test", ip: nil)?.entry == "host4999.z\(4_999 % 997).test")
    }

    @Test func canBeAskedByManyThreadsAtOnce() async {
        let all = names(5_000), index = BlocklistIndex(lists: [list(all)])
        let found = await withTaskGroup(of: Int.self) { group in
            for _ in 0..<8 { group.addTask { all.filter { index.match(host: $0, ip: nil)?.entry == $0 }.count } }
            return await group.reduce(0, +)
        }
        #expect(found == 8 * all.count)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"))
    func benchmark() {
        func heap() -> Int { var s = malloc_statistics_t(); malloc_zone_statistics(nil, &s); return s.size_in_use }
        let start = heap()
        let l = list((0..<700_000).map { "h\($0).z\($0 % 5_003).bench.test" } + (0..<300_000).map { "*.d\($0).wild\($0 % 997).test" })
        let held = heap()
        let began = Date(), index = BlocklistIndex(lists: [l]), build = Date().timeIntervalSince(began)
        let hit = (0..<2_000).map { "h\($0).z\($0 % 5_003).bench.test" } + (0..<2_000).map { "a.b.d\($0).wild\($0 % 997).test" }
        let miss = (0..<4_000).map { "www.cdn\($0).site\($0 % 331).example.org" }
        func time(_ probes: [String]) -> Double {
            let t = Date(); var found = 0
            for _ in 0..<50 { for p in probes where index.match(host: p, ip: nil) != nil { found += 1 } }
            return Date().timeIntervalSince(t) / Double(50 * probes.count) * 1e9 + Double(found & 0)
        }
        print("BENCH rust: entries \((held - start) / 1_048_576) MiB, index \((heap() - held) / 1_048_576) MiB, build \(String(format: "%.2f", build)) s, hit \(Int(time(hit))) ns, miss \(Int(time(miss))) ns")
    }
}

@Suite("Blocklist entries") struct BlocklistEntriesTests {
    private let values = ["ads.example", "*.track.example", "192.0.2.1", "198.51.100.0/24", "https://evil.example/p"]

    @Test func behaveAsAnArrayOfEntries() {
        let array = values.compactMap(BlocklistEntry.init), entries = BlocklistEntries(array)
        #expect(Array(entries) == array && entries.count == 5 && entries.map(\.kind) == [.host, .domain, .ip, .cidr, .url])
        var changed = entries
        changed.append(BlocklistEntry("more.example")!)
        changed.remove(at: 0)
        #expect(changed.map(\.value) == values.dropFirst() + ["more.example"] && entries.count == 5)
        #expect(entries == BlocklistEntries(array) && entries != changed && BlocklistEntries() == [] && entries != [])
        #expect(Set([entries, BlocklistEntries(array), changed]).count == 2)
        #expect(entries.select("example") == [0, 1, 4] && BlocklistEntries().select("a").isEmpty)
    }

    @Test func theQuickCheckReadsAnEntryAsTheFullOneDoes() {
        let parts = ["a", "ads", "0", "1", "01", "255", "256", "0x7f", "-", "a-", "-a", "x_y", "", "*", "ż", "A", "com", "1/24", "::1", "dead:beef", " ", "\u{0}", String(repeating: "b", count: 63), String(repeating: "b", count: 64)]
        var texts = parts
        for a in parts { for b in parts { texts.append("\(a).\(b)"); for c in parts { texts.append("\(a).\(b).\(c)"); texts.append("\(a).\(b).\(c).1") } } }
        texts += [4, 5].map { Array(repeating: String(repeating: "c", count: 62), count: $0).joined(separator: ".") }
        for text in texts where !text.hasPrefix(" ") {
            let quick = BlocklistEntry(text), full = BlocklistEntry(" " + text)
            #expect(quick == full && quick?.kind == full?.kind, "\(text)")
        }
    }

    @Test func areStoredAsTheArrayOfTextsTheyAlwaysWere() throws {
        let array = values.compactMap(BlocklistEntry.init)
        let data = try JSONEncoder().encode(BlocklistEntries(array))
        #expect(try JSONDecoder().decode([String].self, from: data) == values)
        #expect(try JSONDecoder().decode(BlocklistEntries.self, from: JSONEncoder().encode(array)) == BlocklistEntries(array))
        #expect(throws: DecodingError.self) { try JSONDecoder().decode(BlocklistEntries.self, from: Data(#"["ok.example", "not a name"]"#.utf8)) }
    }
}
