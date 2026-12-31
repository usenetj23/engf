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
        written.startedBy = "/bin/zsh"; written.startedFrom = ["/bin/zsh", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"]
        let s = try await store([written, entry("B", "b.example", ago: 10)])

        let read = try await s.logEntries(LogQuery(), since: .distantPast)

        var first = read[0]
        first.id = 0
        #expect(first == written)
        #expect(read[1].ruleID == nil && read[1].userID == nil && read[1].path.isEmpty && read[1].startedFrom.isEmpty)
        #expect(LogEntry.csv([written]).contains("321,50000,\(rule.uuidString),example.a,/Applications/A.app,Apple,501,,,/bin/zsh,\"/bin/zsh\n/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal\"\r\n"))
    }

    @Test func aChainIsKeptNearestFirstAndCapped() {
        let paths = (1...12).map { "/usr/bin/tool\($0)" }
        var e = entry("A", "a.example")
        e.startedFrom = paths
        #expect(LogEntry.chain(LogEntry.chainText(e.startedFrom)) == Array(paths.prefix(LogEntry.chainLimit)))
        #expect(LogEntry.chainText(["", "/bin/zsh", "/tmp/x\ny", "/tmp/a\rb", "/sbin/launchd"]) == "/bin/zsh\n/tmp/x\u{2424}y\n/tmp/a\u{2424}b\n/sbin/launchd")
        #expect(LogEntry.chain(LogEntry.chainText(["/tmp/x\ny"])) == ["/tmp/x\u{2424}y"], "a line break in a path does not hide the program")
        #expect(LogEntry.chain("").isEmpty)
        let made = LogEntry(at: now, appID: "a", appName: "A", action: .allow, host: "h", ip: "", port: 1, transport: .tcp, direction: .outgoing,
                            interface: "", country: "", reason: "", startedFrom: paths)
        #expect(made.startedFrom.count == LogEntry.chainLimit)
        #expect(LogEntry.programName("/Applications/Safari.app/Contents/MacOS/Safari") == "Safari")
        #expect(LogEntry.programName("/bin/zsh") == "zsh")
        #expect(LogEntry.programName("/Users/x/.local/share/claude/versions/2.1.358") == "claude")
        #expect(LogEntry.programName("/Applications/Some.app/Contents/versions/2.1.358") == "Some")
        #expect(LogEntry.programName("/tmp/2.1.358") == "2.1.358")
    }

    @Test func entriesOfTheSchemaBeforeTheChainStillRead() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("engf.sqlite")
        let raw = try SQLiteDatabase(path: url.path)
        try StoreDatabase(path: url.path).prepare(version: Store.latestSchemaVersion - 1)
        let insert: StaticString = "INSERT INTO connection_log (at, app_id, app_name, action, host, ip, port, protocol, direction, interface, country, reason, pid, local_port, rule_id, bundle_id, path, signature, user_id, started_by, route_kind, route_target, route_rule_id) VALUES (?, 'a', 'A', 'allow', ?, '192.0.2.1', 443, 'tcp', 'outgoing', 'en0', 'PL', 'test', 0, 0, '', '', '', '', -1, '/bin/zsh', NULL, NULL, NULL)"
        try raw.run(insert, [.date(now), .text("old.example")])

        let store = try Store(location: .file(url))
        #expect(await store.schemaVersion == Store.latestSchemaVersion)
        try raw.run(insert, [.date(now.addingTimeInterval(1)), .text("older-build.example")])
        var current = entry("A", "new.example")
        current.at = now.addingTimeInterval(2)
        current.startedFrom = ["/bin/zsh", "/sbin/launchd"]
        try await store.append(log: [current])

        let read = try await store.logEntries(LogQuery(), since: .distantPast)
        #expect(read.map(\.host) == ["new.example", "older-build.example", "old.example"])
        #expect(read.map(\.startedFrom) == [["/bin/zsh", "/sbin/launchd"], [], []])
        #expect(read[2].startedBy == "/bin/zsh")
        let index = LogIndex()
        try await store.refresh(index, last: nil)
        #expect(index.select(LogQuery()).ids.compactMap(index.entry) == read)
    }

    @Test func clearingHistoryEmptiesTheLog() async throws {
        let s = try await store([entry("A", "a.example")])
        try await s.clearHistory()
        #expect(try await s.logEntries(LogQuery(), since: .distantPast).isEmpty)
    }

    @Test func csvDoesNotLetARemoteNameRunAsAFormula() {
        let csv = LogEntry.csv([entry("A", "=cmd.example"), entry("B", "with,comma")])
        #expect(csv.hasPrefix("time,action,application,host,address,port,protocol,direction,interface,country,reason,pid,local_port,rule_id,bundle_id,path,signature,user_id,route,route_rule_id,started_by,started_from\r\n"))
        #expect(csv.contains("'=cmd.example"))
        #expect(csv.contains("\"with,comma\""))
        #expect(CSV.field("one\ntwo") == "\"one\ntwo\"", "a lone line break is quoted")
        #expect(CSV.field("one\rtwo") == "\"one\rtwo\"")
        #expect(CSV.field("\r\n=x") == "\"'\r\n=x\"", "a value that starts with a line break is marked and quoted")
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
