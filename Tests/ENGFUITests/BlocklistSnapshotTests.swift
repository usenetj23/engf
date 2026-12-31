import AppKit
import Foundation
import SwiftUI
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite struct BlocklistSnapshotTests {
    private static let day = Date(timeIntervalSince1970: 1_790_000_000)

    private static func entries(_ values: [String]) -> [BlocklistEntry] { values.compactMap(BlocklistEntry.init) }

    static func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        let remote = try #require(URL(string: "https://lists.example/hosts.txt"))
        let many = entries((1...40).map { "host\($0).ads.example" } + ["203.0.113.7", "198.51.100.0/24", "*.track.example"])
        m.blocklists = [
            Blocklist(name: "Ads and Trackers", summary: "Advertising servers", source: .remote(url: remote), entries: many,
                      blockedToday: 1_234, updatedAt: day, sortOrder: 0, checkedAt: day, subscriptionInterval: 86_400),
            Blocklist(name: "Office File", source: .imported(path: "/tmp/office-blocklist.txt"), entries: entries(["bad.example", "10.9.8.7"]),
                      blockedToday: 3, updatedAt: day, sortOrder: 1, skippedLines: 2, scope: .browsersOnly),
            Blocklist(name: "Failed Feed", source: .remote(url: remote.appendingPathComponent("other")), entries: entries(["x.example"]),
                      updatedAt: day, sortOrder: 2, checkedAt: day, lastError: "The server answered with status 503."),
            Blocklist(name: "Switched Off", source: .imported(path: "/tmp/off.txt"), isEnabled: false, entries: entries(["off.example"]),
                      updatedAt: day, sortOrder: 3),
            Blocklist(name: "Empty", source: .imported(path: "/tmp/empty.txt"), updatedAt: day, sortOrder: 4),
        ]
        var cut = Blocklist(name: "Cut Off Feed", source: .remote(url: remote.appendingPathComponent("cut")), entries: many, updatedAt: day, sortOrder: 5, checkedAt: day)
        cut.heldUpdateCount = 7
        m.blocklists.append(cut)
        m.stagedBlocklistUpdates[cut.id] = StagedBlocklistSummary(added: 0, removed: 36, receivedAt: day)
        m.selectedBlocklistID = m.blocklists.first?.id
        return m
    }

    @Test func renderBlocklists() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let m = try Self.model()
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(BlocklistsScreen().environment(m), size: CGSize(width: 1180, height: 640), appearance: scheme,
                                     to: out.appendingPathComponent("blocklists-lists-\(name).png"))
            for (index, list) in m.blocklists.enumerated() {
                try SnapshotTests.render(BlocklistInspector(listID: list.id, onRemove: { _ in }).environment(m), size: CGSize(width: 360, height: 1100),
                                         appearance: scheme, to: out.appendingPathComponent("blocklists-inspector-\(index)-\(name).png"))
            }
            if let held = m.stagedBlocklistUpdates.keys.first {
                try SnapshotTests.render(BlocklistUpdateReviewSheet(listID: held).environment(m), size: CGSize(width: 720, height: 620),
                                         appearance: scheme, to: out.appendingPathComponent("blocklists-review-\(name).png"))
            }
            try SnapshotTests.render(BlocklistInspector(listID: nil, onRemove: { _ in }).environment(m), size: CGSize(width: 360, height: 400),
                                     appearance: scheme, to: out.appendingPathComponent("blocklists-inspector-none-\(name).png"))
            try SnapshotTests.render(BlocklistEntriesSheet(listID: m.blocklists[0].id).environment(m), size: CGSize(width: 720, height: 600),
                                     appearance: scheme, to: out.appendingPathComponent("blocklists-entries-\(name).png"))
            try SnapshotTests.render(BlocklistSubscribeSheet(onSubscribed: { _ in }).environment(m), size: CGSize(width: 560, height: 900),
                                     appearance: scheme, to: out.appendingPathComponent("blocklists-subscribe-\(name).png"))
            try SnapshotTests.render(BlocklistCheckCard(onShowList: { _ in }).environment(m).padding(), size: CGSize(width: 700, height: 140),
                                     appearance: scheme, to: out.appendingPathComponent("blocklists-check-\(name).png"))
        }
    }
}
