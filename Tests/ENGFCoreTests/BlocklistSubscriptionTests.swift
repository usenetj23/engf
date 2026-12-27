import Foundation
import Testing
@testable import ENGFCore

@Suite("Blocklist subscriptions") struct BlocklistSubscriptionTests {
    @Test func readsExpiresHintFromTheHeader() {
        #expect(BlocklistSubscription.refreshInterval(from: "# Title: X\n# Expires: 8 hours\ndomain.example") == Double(8 * 3_600))
        #expect(BlocklistSubscription.refreshInterval(from: "# expires: 2 days\ndomain.example") == Double(2 * 86_400))
        #expect(BlocklistSubscription.refreshInterval(from: "# Expires: 5 minutes\ndomain.example") == BlocklistSubscription.minimumRefreshInterval)
        #expect(BlocklistSubscription.refreshInterval(from: "# Expires: 30 days\ndomain.example") == BlocklistSubscription.maximumRefreshInterval)
        #expect(BlocklistSubscription.refreshInterval(from: "# Title: X\ndomain.example") == nil)
        #expect(BlocklistSubscription.refreshInterval(from: "domain.example\n# Expires: 8 hours") == nil)
    }

    @Test func suggestedNamePrefersTheTitleHeader() {
        #expect(BlocklistSubscription.suggestedName(url: "https://x.test/tif.txt", text: "# Title: HaGeZi's TIF\n# Expires: 8 hours") == "HaGeZi's TIF")
        #expect(BlocklistSubscription.suggestedName(url: "https://x.test/KADhosts.txt", text: "127.0.0.1 ads.example") == "KADhosts")
    }

    @Test func isDueHonorsTheStoredInterval() {
        let t = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(!BlocklistSubscription.isDue(updatedAt: t, interval: nil, now: t.addingTimeInterval(86_400 - 1)))
        #expect(BlocklistSubscription.isDue(updatedAt: t, interval: nil, now: t.addingTimeInterval(86_400)))
        #expect(BlocklistSubscription.isDue(updatedAt: t, interval: 3_600, now: t.addingTimeInterval(3_601)))
    }

    @Test func presetsAreHTTPS() {
        for preset in BlocklistSubscription.presets {
            #expect(URL(string: preset.url)?.scheme == "https", "preset \(preset.name) is not HTTPS")
        }
    }

    @Test func theHeaderIsReadFromTheFirstLinesOnly() {
        let header = "# Title: Big\r\n# Expires: 2 days\r\n"
        let body = String(repeating: "ads.example\n", count: 100_000)
        #expect(BlocklistSubscription.refreshInterval(from: header + body) == Double(2 * 86_400))
        #expect(BlocklistSubscription.suggestedName(url: "https://x.test/big.txt", text: header + body) == "Big")
        #expect(BlocklistSubscription.leadingLines(of: header + body).count == 40)
        #expect(BlocklistSubscription.leadingLines(of: "one").map(String.init) == ["one"])
        #expect(BlocklistSubscription.leadingLines(of: "a\n\nb").map(String.init) == ["a", "", "b"])
    }
}

@Suite("Blocklist feed authentication") struct BlocklistFeedAuthTests {
    @Test func buildsTheBasicAuthHeader() {
        let auth = FeedAuth(username: "user", apiKey: "secret")
        let expected = "Basic " + Data("user:secret".utf8).base64EncodedString()
        #expect(auth.authorizationHeader == expected)
        #expect(!auth.isEmpty)
        #expect(FeedAuth(username: "", apiKey: "key").authorizationHeader.hasPrefix("Basic "))
        #expect(FeedAuth(username: "", apiKey: "").isEmpty)
    }

    @Test func requestCarriesCredentialsOnlyWhenTheFeedNeedsThem() {
        let url = URL(string: "https://api.sekoia.io/v2/inthreat/collections/abc/objects")!
        let plain = BlocklistDownload.listRequest(url)
        #expect(plain.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(plain.value(forHTTPHeaderField: "Accept")?.contains("text/plain") == true)
        let withAuth = BlocklistDownload.listRequest(url, auth: FeedAuth(username: "user", apiKey: "secret"))
        #expect(withAuth.value(forHTTPHeaderField: "Authorization") == FeedAuth(username: "user", apiKey: "secret").authorizationHeader)
        #expect(BlocklistDownload.listRequest(url, auth: FeedAuth(username: "user", apiKey: "")).value(forHTTPHeaderField: "Authorization") == nil)
    }

    @Test func offeredListsArePlainHTTPSAddresses() {
        for offer in BlocklistDownload.offers {
            #expect(offer.url.scheme == "https", "offer \(offer.name) is not HTTPS")
            #expect(offer.url.user() == nil && offer.url.password() == nil, "offer \(offer.name) embeds credentials")
            #expect(BlocklistDownload.subscriptionURL(offer.url.absoluteString) == offer.url)
        }
        #expect(BlocklistDownload.offers.allSatisfy { !$0.url.path.hasSuffix("-onlydomains.txt") })
        let hosts = Set(BlocklistDownload.offers.map(\.url.host))
        for host in ["hole.cert.pl", "cdn.jsdelivr.net", "raw.githubusercontent.com", "phishing.army",
                     "feodotracker.abuse.ch", "small.oisd.nl", "big.oisd.nl"] {
            #expect(hosts.contains(host), "missing offer from \(host)")
        }
    }

    @Test func ipFeedsParseLikeAnyOtherList() {
        let result = BlocklistParser.parse("""
        # Last updated: 2026-12-04 11:34:20 UTC
        185.220.101.1
        45.155.205.233
        185.220.101.1
        """)
        #expect(result.entries.count == 2)
        #expect(result.entries.allSatisfy { $0.kind == .ip })
        #expect(result.duplicates == 1)
        #expect(result.rejectedLines == 0)
    }

    @Test func aListWhoseRangesTogetherCoverTheInternetIsRefused() throws {
        let excessive = (11...99).map { "\($0).0.0.0/8" }.joined(separator: "\n")
        let parsed = BlocklistParser.parse(excessive + "\n127.0.0.1\n10.0.0.0/8\n192.168.1.1\nads.example\n*.track.example")
        #expect(parsed.entries.count(where: { $0.kind == .cidr }) == 90)
        #expect(throws: BlocklistDownload.Failure.coversTooMuch) { try parsed.keepingReachable() }
        #expect(!parsed.entries.areReachable)

        #expect(throws: BlocklistDownload.Failure.empty(rejectedLines: 2)) { try BlocklistParser.parse("0.0.0.0/0\n::/0").keepingReachable() }

        let local = BlocklistParser.parse("127.0.0.1\n10.0.0.0/8\n192.168.1.1\nads.example\n*.track.example")
        let safe = try local.keepingReachable()
        #expect(safe.entries.map(\.value).sorted() == ["*.track.example", "ads.example"])
        #expect(safe.rejectedLines == local.rejectedLines + 3 && !local.entries.areReachable && safe.entries.areReachable)

        let legit = BlocklistParser.parse((11...60).map { "\($0).0.0.0/8" }.joined(separator: "\n") + "\nads.example")
        let kept = try legit.keepingReachable()
        #expect(kept.entries.count(where: { $0.kind == .cidr }) == 50)
        #expect(kept.entries.count == legit.entries.count && kept.rejectedLines == legit.rejectedLines)
    }

    @Test func aFewBlocksHoldMostOfIPv6SoTheirLimitIsLower() throws {
        let used = ["2001", "2606", "2607", "2620", "2a00", "2a01", "2a02", "2a03", "2404"].map { "\($0)::/16" }
        #expect(throws: BlocklistDownload.Failure.coversTooMuch) { try BlocklistParser.parse(used.joined(separator: "\n")).keepingReachable() }
        let networks = (0..<4096).map { "2a0\(String($0 >> 8, radix: 16)):\(String(($0 & 255) << 8, radix: 16))::/32" }
        let list = BlocklistParser.parse(networks.joined(separator: "\n"))
        #expect(list.entries.count == 4096)
        #expect(try list.keepingReachable().entries.count == 4096)
    }

    @Test func rangesOfNAT64AddressesCountAsTheirServers() throws {
        let list = BlocklistParser.parse("64:ff9b::/96\n64:ff9b::/64\n64:ff9b::c0a8:101\n64:ff9b::808:808")
        #expect(try list.keepingReachable().entries.map(\.value) == ["64:ff9b::808:808"])
        let split = (11...99).map { "64:ff9b::\(String($0 << 8, radix: 16)):0/104" }.joined(separator: "\n")
        #expect(throws: BlocklistDownload.Failure.coversTooMuch) { try BlocklistParser.parse(split).keepingReachable() }
    }

    @Test func legacySubscribedSourceDecodes() throws {
        let legacy = """
        {"id":"08AC7F86-42ED-4429-9D61-313C4383DBCE","name":"domains", \
        "source":{"subscribed":{"url":"https://hole.cert.pl/domains/v2/domains.txt"}}}
        """
        let list = try JSONDecoder().decode(Blocklist.self, from: Data(legacy.utf8))
        guard case .remote(let url) = list.source else {
            Issue.record("Legacy subscribed source should decode as .remote, got \(list.source)")
            return
        }
        #expect(url == URL(string: "https://hole.cert.pl/domains/v2/domains.txt"))
    }

    @Test func sourceEncodesCurrentShapeOnly() throws {
        let url = URL(string: "https://example.com/feed.txt")!
        let data = try JSONEncoder().encode(BlocklistSource.remote(url: url))
        let json = String(decoding: data, as: UTF8.self)
        #expect(json.contains("\"remote\"") && !json.contains("subscribed"))
        #expect(try JSONDecoder().decode(BlocklistSource.self, from: data) == .remote(url: url))
    }
}
