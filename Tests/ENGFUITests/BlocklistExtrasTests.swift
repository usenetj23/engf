import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

struct BlocklistExtrasTests {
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
