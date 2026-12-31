import Foundation
import Testing
@testable import ENGFCore

@Suite("URL blocklist entries") struct BlocklistURLTests {
    @Test func aServerThatCannotBeWrittenIsASkippedLine() {
        let long = String(repeating: "ż", count: 62)
        let result = BlocklistParser.parse("http://żółw.example/\nhttp://\(long).example/\nhttp://a.example/ż")
        #expect(result.entries.map(\.value) == ["http://żółw.example/", "http://a.example/ż"])
        #expect(result.rejectedLines == 1)
    }

    @Test func parsesFullURLsAndRestoresDefangedSchemes() {
        let e = BlocklistEntry("https://evil.example/phish/login")
        #expect(e?.kind == .url)
        #expect(e?.value == "https://evil.example/phish/login")
        #expect(BlocklistEntry("hxxp://bad.example/x")?.value == "http://bad.example/x")
        #expect(BlocklistEntry("HXXPS://Bad.Example/Y")?.value == "https://bad.example/y")
        #expect(BlocklistEntry("https://") == nil)
        #expect(BlocklistEntry("http://") == nil)
        #expect(BlocklistEntry("evil.example")?.kind == .host)
    }

    @Test func indexEnforcesURLFeedsOnTheirHost() {
        let list = Blocklist(name: "Phish", summary: "",
                             source: .remote(url: URL(string: "https://feed.test/list.txt")!),
                             entries: [BlocklistEntry("https://evil.example/phish/login")!,
                                       BlocklistEntry("http://c2.test/beacon")!],
                             updatedAt: Date(), sortOrder: 0)
        let index = BlocklistIndex(lists: [list])
        let hit = index.match(host: "evil.example", ip: nil)
        #expect(hit?.entry == "https://evil.example/phish/login")
        #expect(hit?.listID == list.id)
        #expect(index.match(host: "c2.test", ip: nil) != nil)
        #expect(index.match(host: "innocent.example", ip: nil) == nil)
        #expect(index.match(host: "sub.evil.example", ip: nil) == nil)
    }

    @Test func csvFeedsReadTheIndicatorColumn() {
        let tweet = """
        timestamp,account,type,domain|url|ip,indicator,tags,tweet_url
        2026-11-28 00:01:29,PhishStats,url,https://bjwchyy.com/ALWzhBkH/,,#phishing,https://x.com/1
        2026-11-28 00:02:00,PhishStats,domain,bad-domain.example,,#phishing,https://x.com/2
        """
        let r = BlocklistParser.parse(tweet, csvColumn: 3)
        #expect(r.entries.count == 2)
        #expect(r.entries[0].kind == .url)
        #expect(r.entries[1].kind == .host)
        #expect(r.rejectedLines == 1)

        let netapi = """
        domain,threat_type,evidence,first_seen,last_seen
        1gogetrichrightnow.com,sinkhole-ns,"ns sc-a.sinkhole.shadowserver.org",2019-12-18,2026-12-03
        """
        let n = BlocklistParser.parse(netapi, csvColumn: 0)
        #expect(n.entries.count == 1)
        #expect(n.entries[0].value == "1gogetrichrightnow.com")
        #expect(n.rejectedLines == 1)
    }

    @Test func downloadReadHonorsTheColumn() throws {
        let csv = Data("domain,threat\n1gogetrichrightnow.com,sinkhole\n".utf8)
        let r = try BlocklistDownload.read(csv, csvColumn: 0)
        #expect(r.entries.count == 1)
        #expect(r.entries[0].kind == .host)
    }

    @Test func feedCsvColumnSurvivesARoundTrip() throws {
        var list = Blocklist(name: "TweetFeed", summary: "",
                             source: .remote(url: URL(string: "https://x.test/week.csv")!),
                             entries: [BlocklistEntry("https://a.example/p")!], updatedAt: Date(), sortOrder: 0)
        list.feedCsvColumn = 3
        let back = try JSONDecoder().decode(Blocklist.self, from: JSONEncoder().encode(list))
        #expect(back.feedCsvColumn == 3)
        #expect(back.entries.first?.value == "https://a.example/p")
        #expect(back.entries.first?.kind == .url)
        #expect(Blocklist(name: "x", summary: "", source: .imported(path: "/tmp/x"), updatedAt: Date()).feedCsvColumn == nil)
    }

    @Test func csvOffersDeclareTheirColumn() {
        let tweet = BlocklistDownload.offers.first { $0.name == "TweetFeed Phishing (week)" }
        #expect(tweet?.csvColumn == 3)
        let netapi = BlocklistDownload.offers.first { $0.name == "NetAPI Compromised Domains" }
        #expect(netapi?.csvColumn == 0)
        #expect(BlocklistDownload.offers.first { $0.name == "OpenPhish Phishing URLs" }?.csvColumn == nil)
        #expect(BlocklistDownload.offers.allSatisfy { $0.csvColumn == nil || ($0.csvColumn ?? -1) >= 0 })
    }

    @Test func overlongLinesAndURLsAreRefused() {
        let longPath = String(repeating: "a", count: 2_048)
        let longLine = String(repeating: "b", count: 4_096 + 1) + ".example"
        let text = ["ok.example", "https://phish.example/\(longPath)", longLine, "https://phish.example/short"].joined(separator: "\n")
        let parsed = BlocklistParser.parse(text)
        #expect(parsed.entries.map(\.value) == ["ok.example", "https://phish.example/short"])
        #expect(parsed.rejectedLines == 2)
        let fits = "https://phish.example/" + String(repeating: "c", count: 2_048 - 22)
        #expect(BlocklistParser.parse(fits).entries.first?.value == fits)
        #expect(BlocklistParser.parse("1,https://phish.example/\(longPath)", csvColumn: 1).entries.isEmpty)
    }

    @Test func aDuplicatePastTheLimitIsNotCounted() {
        let parsed = BlocklistParser.parse("a.example\nb.example\na.example", maxEntries: 1)
        #expect(parsed.isOverLimit && parsed.entries.map(\.value) == ["a.example"])
    }
}
