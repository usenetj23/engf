import Foundation
import Testing
@testable import ENGFCore

@Suite("Staged blocklist updates") struct BlocklistStagingTests {
    private func entries(_ values: String...) -> BlocklistEntries { BlocklistEntries(values.compactMap { BlocklistEntry($0) }) }

    private func log(_ app: String, _ host: String, ip: String = "", action: RuleAction = .allow,
                     direction: TrafficDirection = .outgoing) -> LogEntry {
        LogEntry(at: Date(), appID: app, appName: app, action: action, host: host, ip: ip, port: 443,
                 transport: .tcp, direction: direction, interface: "en0", country: "", reason: "")
    }

    @Test func diffListsAddedAndRemovedSorted() {
        let diff = BlocklistDiff(old: entries("a.test", "b.test", "c.test"), new: entries("b.test", "z.test", "d.test"))
        #expect(diff.added == ["d.test", "z.test"])
        #expect(diff.removed == ["a.test", "c.test"])
        #expect(BlocklistDiff(old: entries("a.test"), new: entries("a.test")).isEmpty)
    }

    @Test func impactCountsOnlyNewlyBlockedAllowedOutgoingByApp() {
        let old = entries("old.test")
        let new = entries("old.test", "ads.test", "*.track.test")
        let rows = [log("Safari", "ads.test"), log("Safari", "ads.test"), log("Safari", "x.track.test"),
                    log("Mail", "ads.test"),
                    log("Safari", "old.test"),
                    log("Safari", "ads.test", action: .deny),
                    log("Safari", "ads.test", direction: .incoming),
                    log("Safari", "fine.test")]
        let impact = BlocklistImpact.newlyBlocked(old: old, new: new, log: rows)
        #expect(impact.map(\.appName) == ["Safari", "Mail"])
        #expect(impact[0].connections == 3)
        #expect(impact[0].targets.first == .init(name: "ads.test", connections: 2))
        #expect(impact[1].connections == 1)
    }

    @Test func impactMatchesAddressesWhenThereIsNoHost() {
        let rows = [log("curl", "", ip: "203.0.113.9"), log("curl", "", ip: "198.51.100.1")]
        let impact = BlocklistImpact.newlyBlocked(old: [], new: entries("203.0.113.0/24"), log: rows)
        #expect(impact.count == 1)
        #expect(impact[0].targets == [.init(name: "203.0.113.9", connections: 1)])
    }

    @Test func nothingAddedMeansNoImpact() {
        #expect(BlocklistImpact.newlyBlocked(old: entries("a.test", "b.test"), new: entries("a.test"),
                                             log: [log("Safari", "b.test")]).isEmpty)
    }

    @Test func pendingStoreSurvivesReloadAndRemoves() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-pending-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let id = UUID()
        let result = BlocklistParser.parse("a.test\n*.b.test\n10.0.0.0/8\n")
        let update = PendingBlocklistUpdate(listID: id, result: result, receivedAt: Date(timeIntervalSince1970: 100))
        try PendingBlocklistStore(directory: dir).save(update)
        let reopened = PendingBlocklistStore(directory: dir)
        #expect(reopened.pendingIDs() == [id])
        #expect(reopened.load(id) == update)
        reopened.remove(id)
        #expect(reopened.load(id) == nil)
        #expect(reopened.pendingIDs().isEmpty)
    }

    @Test func reviewSettingIsOffAndSurvivesCoding() throws {
        #expect(AppSettings().reviewBlocklistUpdates == false)
        var s = AppSettings(); s.reviewBlocklistUpdates = true
        let back = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(s))
        #expect(back.reviewBlocklistUpdates)
    }
}
