import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Shortcuts queries") struct ShortcutQueryTests {
    private func model(reading: Bool = true) -> AppModel {
        let m = T.model()
        m.updateSettings { $0.shortcutsMayReadConnections = reading }
        return m
    }

    @Test func readingIsOffByDefault() {
        let m = model(reading: false)
        #expect(!AppSettings().shortcutsMayReadConnections)
        #expect(throws: ShortcutError.readingNotAllowed) { try m.shortcutConnections(app: nil, liveOnly: false, limit: 10) }
        #expect(throws: ShortcutError.readingNotAllowed) { try m.shortcutBlocked(app: nil, minutes: 60, limit: 10) }
        #expect(throws: ShortcutError.readingNotAllowed) { try m.shortcutStatistics(app: nil, range: .h24) }
    }

    @Test func connectionsOfOneApplication() throws {
        let m = model()
        let lines = try m.shortcutConnections(app: "slack", liveOnly: false, limit: 10)
        #expect(lines.count == 2 && lines.allSatisfy { $0.hasPrefix("Slack, ") })
        #expect(lines.contains { $0.contains("wss.chat.example:443") })
        #expect(try m.shortcutConnections(app: "com.example.browser", liveOnly: false, limit: 10).count == 2)
        #expect(try m.shortcutConnections(app: "  ", liveOnly: false, limit: 10).count == 4)
        #expect(try m.shortcutConnections(app: nil, liveOnly: false, limit: 1).count == 1)
    }

    @Test func liveOnlyLeavesOutBlocked() throws {
        let lines = try model().shortcutConnections(app: "Browser", liveOnly: true, limit: 10)
        #expect(lines.count == 1 && lines[0].contains("www.site.example"))
    }

    @Test func unknownApplicationIsAnError() {
        #expect(throws: ShortcutError.unknownApplication) { try model().shortcutConnections(app: "Nothing", liveOnly: false, limit: 5) }
    }

    @Test func blockedListsOnlyDenied() throws {
        let lines = try model().shortcutBlocked(app: nil, minutes: 60, limit: 10)
        #expect(lines.count == 1 && lines[0].contains("ads.tracker.example"))
    }

    @Test func statisticsNameTheRangeAndTotals() throws {
        let lines = try model().shortcutStatistics(app: nil, range: .h24)
        #expect(lines.first == "Last 24 hours")
        #expect(lines.contains { $0.hasPrefix("Connections: ") } && lines.contains { $0.hasPrefix("Denied: ") })
    }

    @Test func denyingNeedsTheExactNameAndNoSwitch() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.handle(.opened(T.flow(T.slack, host: "wss.chat.example", ip: "203.0.113.1")))
        m.refreshConnections()
        #expect(throws: ShortcutError.unknownApplication) { try m.shortcutDeny(app: "Sla", .fiveMinutes) }
        try m.shortcutDeny(app: "SLACK", .fiveMinutes)
        #expect(m.temporaryDecisions.count == 1 && m.temporaryDecisions.first?.action == .deny)
    }
}
