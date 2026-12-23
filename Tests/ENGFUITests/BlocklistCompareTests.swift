import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Downloaded lists compared off the main actor")
struct BlocklistCompareTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func model(with domains: [String]) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        let url = try #require(URL(string: "https://lists.example/domains.txt"))
        m.blocklists = [Blocklist(name: "Feed", source: .remote(url: url), entries: BlocklistEntries(domains.compactMap { BlocklistEntry($0) }),
                                  updatedAt: t0)]
        return m
    }

    @Test func orderDoesNotMakeListsDiffer() {
        let a = BlocklistParser.parse("a.example\nb.example").entries
        let b = BlocklistParser.parse("b.example\na.example").entries
        #expect(!AppModel.entriesDiffer(a, from: b))
        #expect(AppModel.entriesDiffer(BlocklistParser.parse("c.example").entries, from: b))
        #expect(AppModel.entriesDiffer(BlocklistParser.parse("a.example").entries, from: b), "another count")
    }

    @Test func aComparisonOfTheSameEntriesIsUsed() throws {
        let m = try model(with: ["a.example"])
        let parsed = BlocklistParser.parse("b.example")
        m.apply(.success(parsed), toListAt: 0, at: t0.addingTimeInterval(60),
                compared: AppModel.Comparison(version: t0, count: 1, differs: false))
        #expect(m.blocklists[0].entries.map(\.value) == ["a.example"])
    }

    @Test func entriesChangedDuringTheDownloadAreComparedAgain() throws {
        let m = try model(with: ["a.example"])
        let parsed = BlocklistParser.parse("b.example")
        m.apply(.success(parsed), toListAt: 0, at: t0.addingTimeInterval(60),
                compared: AppModel.Comparison(version: t0.addingTimeInterval(-1), count: 1, differs: false))
        #expect(m.blocklists[0].entries.map(\.value) == ["b.example"])
    }
}
