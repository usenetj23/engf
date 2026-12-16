import Foundation
import Testing
@testable import ENGFCore

@Suite("Connection log") struct ConnectionLogTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func entry(_ app: String, _ host: String, _ action: RuleAction = .allow, ago: TimeInterval = 0, port: UInt16 = 443) -> LogEntry {
        LogEntry(at: now.addingTimeInterval(-ago), appID: app.lowercased(), appName: app, action: action, host: host,
                 ip: "192.0.2.1", port: port, transport: .tcp, direction: .outgoing, interface: "en0", country: "PL", reason: "test")
    }

    private func store(_ entries: [LogEntry]) async throws -> Store {
        let store = try Store(location: .memory)
        try await store.append(log: entries)
        return store
    }

    @Test func newestFirstWithinTheRange() async throws {
        let s = try await store([entry("A", "old.example", ago: 7200), entry("B", "new.example", ago: 60)])
        let hour = try await s.logEntries(LogQuery(), since: now.addingTimeInterval(-3600))
        #expect(hour.map(\.host) == ["new.example"])
        let all = try await s.logEntries(LogQuery(), since: .distantPast)
        let older = try await s.logEntries(LogQuery(), since: .distantPast, until: now.addingTimeInterval(-3600))
        #expect(older.count == all.count - hour.count)
        #expect(all.map(\.host) == ["new.example", "old.example"])
        #expect(all.allSatisfy { $0.id > 0 })
    }

    @Test func filtersByActionAndByText() async throws {
        let s = try await store([entry("Safari", "a.example"), entry("Chat", "b.example", .deny, port: 3000)])
        #expect(try await s.logEntries(LogQuery(action: .deny), since: .distantPast).map(\.appName) == ["Chat"])
        #expect(try await s.logEntries(LogQuery(text: "safa"), since: .distantPast).map(\.appName) == ["Safari"])
        #expect(try await s.logEntries(LogQuery(text: "3000"), since: .distantPast).map(\.appName) == ["Chat"])
        #expect(try await s.logEntries(LogQuery(text: "%"), since: .distantPast).isEmpty, "a typed % is not a wildcard")
    }

    @Test func routedAndInspectionDropsAreFoundByWhatWasStored() async throws {
        var routed = entry("Chrome", "routed.example")
        routed.route = RouteOutcome(kind: .via, target: "en7")
        var named = entry("Zoom", "named.example", .deny)
        named.reason = "Block via hotspot"
        var dropped = entry("Curl", "ids.example", .deny)
        dropped.reason = InspectionReport.dropReason(InspectionHit(sid: 1, message: "rule 1", priority: 1, outbound: true, drops: true))
        var mismatch = entry("Nc", "odd.example", .deny)
        mismatch.reason = InspectionReport.mismatchDropReason("SSH on 443")
        var pattern = entry("Tool", "bytes.example", .deny)
        pattern.reason = InspectionReport.patternDropReason("Tool")
        var weak = entry("Printer", "old.example", .deny)
        weak.reason = InspectionReport.weakTlsDropReason("TLS 1.0")
        let s = try await store([routed, named, dropped, mismatch, pattern, weak, entry("Safari", "plain.example")])
        #expect(try await s.logEntries(LogQuery(routed: true), since: .distantPast).map(\.appName) == ["Chrome"])
        #expect(try await s.logEntries(LogQuery(droppedByInspection: true), since: .distantPast).map(\.appName).sorted() == ["Curl", "Nc", "Printer", "Tool"])
        #expect(try await s.logEntries(LogQuery(), since: .distantPast).count == 7)
    }

    @Test func criteriaAreAlternativesInOneFieldAndAllApplyAcrossFields() async throws {
        let s = try await store([entry("Safari", "a.example"), entry("Chat", "b.example", .deny, port: 3000),
                                 entry("Mail", "c.example", port: 993)])
        let apps = LogQuery().including(.application, "Safari").including(.application, "Mail")
        #expect(try await s.logEntries(apps, since: .distantPast).map(\.appName).sorted() == ["Mail", "Safari"])
        let narrowed = apps.including(.port, "993")
        #expect(try await s.logEntries(narrowed, since: .distantPast).map(\.appName) == ["Mail"])
        let replaced = apps.filtering(.application, to: "Chat")
        #expect(try await s.logEntries(replaced, since: .distantPast).map(\.appName) == ["Chat"])
        #expect(try await s.logEntries(LogQuery().including(.application, "Saf"), since: .distantPast).isEmpty, "a value is matched whole")
        #expect(narrowed.removing(LogCriterion(field: .port, value: "993")).criteria.count == 2)
    }

    @Test func aFilterSavedBeforeCriteriaStillDecodes() throws {
        let old = Data(#"{"action":"deny","text":"x"}"#.utf8)
        let query = try JSONDecoder().decode(LogQuery.self, from: old)
        #expect(query == LogQuery(action: .deny, text: "x"))
    }

    @Test func pagesAndPrunes() async throws {
        let s = try await store((0..<5).map { entry("A", "h\($0).example", ago: Double(50 - $0)) })
        #expect(try await s.logEntries(LogQuery(), since: .distantPast, limit: 2, offset: 2).map(\.host) == ["h2.example", "h1.example"])
        try await s.pruneLog(before: now.addingTimeInterval(-47.5), keeping: 2)
        #expect(try await s.logEntries(LogQuery(), since: .distantPast).map(\.host) == ["h4.example", "h3.example"])
    }

    @Test func keepsWhatTheProcessAndTheRuleWere() async throws {
        let rule = UUID()
        var written = entry("A", "a.example")
        written.pid = 321; written.localPort = 50_000; written.ruleID = rule; written.bundleID = "example.a"
        written.path = "/Applications/A.app"; written.signature = "Apple"; written.userID = 501
        let s = try await store([written, entry("B", "b.example", ago: 10)])

        let read = try await s.logEntries(LogQuery(), since: .distantPast)

        var first = read[0]
        first.id = 0
        #expect(first == written)
        #expect(read[1].ruleID == nil && read[1].userID == nil && read[1].path.isEmpty)
        #expect(LogEntry.csv([written]).contains("321,50000,\(rule.uuidString),example.a,/Applications/A.app,Apple,501,,\r\n"))
    }

    @Test func clearingHistoryEmptiesTheLog() async throws {
        let s = try await store([entry("A", "a.example")])
        try await s.clearHistory()
        #expect(try await s.logEntries(LogQuery(), since: .distantPast).isEmpty)
    }

    @Test func csvDoesNotLetARemoteNameRunAsAFormula() {
        let csv = LogEntry.csv([entry("A", "=cmd.example"), entry("B", "with,comma")])
        #expect(csv.hasPrefix("time,action,application,host,address,port,protocol,direction,interface,country,reason,pid,local_port,rule_id,bundle_id,path,signature,user_id,route,route_rule_id\r\n"))
        #expect(csv.contains("'=cmd.example"))
        #expect(csv.contains("\"with,comma\""))
    }

    @Test func removingHistoryTakesOnlyTheEntriesOfThoseConnections() async throws {
        let s = try await store([entry("A", "gone.example"), entry("A", "gone.example"), entry("A", "kept.example"),
                                 entry("B", "gone.example"), entry("A", "gone.example", port: 80)])
        let connection = Connection(app: AppIdentity(name: "A", bundleID: "a", path: "/A", signing: CodeSigning(kind: .adHoc)),
                                    endpoint: Endpoint(host: "gone.example", ip: "192.0.2.1", port: 443, transport: .tcp),
                                    verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        #expect(connection.app.id == "a")
        try await s.deleteHistory(of: [connection])
        let left = try await s.logEntries(LogQuery(), since: .distantPast)
        #expect(left.count == 3)
        #expect(left.contains { $0.appID == "a" && $0.host == "kept.example" })
        #expect(left.contains { $0.appID == "b" && $0.host == "gone.example" })
        #expect(left.contains { $0.appID == "a" && $0.host == "gone.example" && $0.port == 80 })
    }
}
