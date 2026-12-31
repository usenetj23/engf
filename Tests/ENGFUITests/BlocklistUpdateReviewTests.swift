import AppKit
import SwiftUI
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Blocklist update review") struct BlocklistUpdateReviewTests {
    @Test func theOnlySideWithEntriesIsShown() {
        typealias Sheet = BlocklistUpdateReviewSheet
        #expect(Sheet.showsRemoved(false, added: 0, removed: 17))
        #expect(!Sheet.showsRemoved(true, added: 4, removed: 0))
        for chosen in [false, true] {
            #expect(Sheet.showsRemoved(chosen, added: 4, removed: 17) == chosen)
            #expect(Sheet.showsRemoved(chosen, added: 0, removed: 0) == chosen)
        }
    }

    @Test func aCutDownloadOpensOnTheRemovedEntries() async throws {
        let m = T.model()
        let parsed = { (count: Int) in BlocklistParser.parse((0..<count).map { "gone\($0).example" }.joined(separator: "\n")) }
        let list = Blocklist(name: "Ads", source: .remote(url: try #require(URL(string: "https://lists.example/ads.txt"))), entries: parsed(20).entries)
        m.blocklists = [list]
        m.stageBlocklistUpdate(parsed(3), forListAt: 0, at: Date())
        await m.stagedWork(list.id)
        defer { m.discardStagedUpdate(list.id) }
        #expect(m.stagedBlocklistUpdates[list.id]?.removed == 17)
        try await expect("gone12.example", in: BlocklistUpdateReviewSheet(listID: list.id).environment(m), size: CGSize(width: 720, height: 620))
    }

    @Test func aListWithoutEntriesSaysSoAndASearchWithoutResultsToo() async throws {
        let size = CGSize(width: 500, height: 300)
        try await expect("No Entries", in: TextListTable(texts: TextList(), filter: "", count: .constant(0)), size: size)
        try await expect("No Results", in: TextListTable(texts: TextList(["ads.example"], text: \.self), filter: "shop", count: .constant(0)), size: size)
    }

    private func expect(_ words: String, in view: some View, size: CGSize) async throws {
        let hosted = SnapshotTests.host(view, size: size, appearance: .aqua, style: .borderless)
        var lines: [String] = []
        for _ in 0..<40 {
            guard let read = SnapshotCheck.reads(words, in: try #require(SnapshotTests.picture(of: hosted))) else { return }
            if read.found { return }
            lines = read.lines
            try await Task.sleep(for: .milliseconds(250))
            hosted.view.layoutSubtreeIfNeeded()
        }
        Issue.record("no \"\(words)\" in \(lines)")
    }
}
