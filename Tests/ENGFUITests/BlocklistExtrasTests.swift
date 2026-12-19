import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

struct BlocklistExtrasTests {
    @Test func aCheckAnswerNamesItsListAndSaysWhatItFound() {
        #expect(BlocklistCheck.blocked(listName: "Ads", entry: "*.ads.example").list! == ("Ads", true))
        #expect(BlocklistCheck.onDisabledList(listName: "Off").list! == ("Off", false))
        #expect(BlocklistCheck.clear.list == nil && BlocklistCheck.empty.list == nil)
        #expect(BlocklistCheck.blocked(listName: "Ads", entry: "*.ads.example").message == "Blocked by “Ads”. It matches *.ads.example.")
    }

    @Test func theShownListsKeepTheirOrderAndMatchTheSearchAnywhere() {
        let lists = [Blocklist(name: "Second", summary: "Malware hosts", source: .imported(path: "/tmp/b.txt"), sortOrder: 2),
                     Blocklist(name: "First", source: .imported(path: "/tmp/a.txt"), sortOrder: 1)]
        #expect(Blocklist.shown(lists, search: " ").map(\.name) == ["First", "Second"])
        #expect(Blocklist.shown(lists, search: "MALWARE").map(\.name) == ["Second"])
        #expect(Blocklist.shown(lists, search: "a.txt").map(\.name) == ["First"])
        #expect(Blocklist.shown(lists, search: "nothing").isEmpty)
    }

    @Test func removingAListSaysWhatStopsAndWhatStays() throws {
        let file = Blocklist(name: "File", source: .imported(path: "/tmp/a.txt"), entries: [try #require(BlocklistEntry("a.example"))])
        #expect(file.removalConsequences(exceptions: 0)
                == "Its 1 entries stop blocking and the list is removed from all profiles. Your original file isn’t touched.")
        let feed = Blocklist(name: "Feed", source: .remote(url: try #require(URL(string: "https://lists.example/a.txt"))))
        #expect(feed.removalConsequences(exceptions: 2)
                == "Its 0 entries stop blocking and the list is removed from all profiles. eNGF stops downloading it. 2 exception rules stay in Rules.")
        #expect(feed.removalConsequences(exceptions: 1).hasSuffix("1 exception rule stays in Rules."))
    }

    @Test func typedAddressesAreCheckedBeforeSubscribing() throws {
        #expect(TypedSubscription.read(addresses: "  ", name: "", username: "", apiKey: "") == nil)
        let refused = TypedSubscription.read(addresses: "http://plain.example/list.txt", name: "", username: "", apiKey: "")
        guard case .failure(let refusal) = refused else { Issue.record("expected a refusal"); return }
        #expect(refusal.title == "Can’t use this address")
        let two = "https://a.example/list.txt\nhttps://b.example/list.txt"
        #expect(TypedSubscription.read(addresses: two, name: "Mine", username: "", apiKey: " key ")
                == .failure(.init(title: "One address at a time", message: "A list with an API key is subscribed on its own.")))
        let several = try TypedSubscription.read(addresses: two, name: "Mine", username: "", apiKey: "")?.get()
        #expect(several?.urls.count == 2 && several?.name == nil && several?.credentials == nil)
        let one = try TypedSubscription.read(addresses: "https://a.example/list.txt", name: " Mine ", username: " me ", apiKey: " key ")?.get()
        #expect(one?.name == "Mine" && one?.credentials == FeedAuth(username: "me", apiKey: "key"))
    }

    @Test func anExceptionAllowsARangeOrANormalDomainAndNothingElse() throws {
        #expect(ServerMatcher(exceptionQuery: " Ads.Example.COM ") == .host("ads.example.com"))
        #expect(ServerMatcher(exceptionQuery: "10.0.0.0/8") == .cidr(try #require(CIDR("10.0.0.0/8"))))
        #expect(ServerMatcher(exceptionQuery: "not a host") == nil)
    }

    @Test func severalAddressesAreReadAndOneBadOneIsNamed() {
        let read = BlocklistDownload.subscriptionAddresses("https://a.example/list.txt\n https://b.example/list.txt, nonsense")
        #expect(read.urls.map(\.absoluteString) == ["https://a.example/list.txt", "https://b.example/list.txt"])
        #expect(read.rejected == ["nonsense"])
    }

    @Test func theUsersIntervalBeatsTheListsOwnAndSurvivesSaving() throws {
        let checked = Date(timeIntervalSince1970: 1_000_000)
        var list = Blocklist(name: "L", source: .remote(url: try #require(URL(string: "https://a.example/l.txt"))),
                             checkedAt: checked, subscriptionInterval: 86_400)
        list.chosenInterval = 3_600
        #expect(BlocklistDownload.isDue(list, now: checked.addingTimeInterval(3_700)))
        list.chosenInterval = 604_800
        #expect(!BlocklistDownload.isDue(list, now: checked.addingTimeInterval(90_000)))
        let read = try JSONDecoder().decode(Blocklist.self, from: JSONEncoder().encode(list))
        #expect(read.chosenInterval == list.chosenInterval)
    }
}
