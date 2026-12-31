import Foundation
import Testing
@testable import ENGFCore

@Suite("Log index") struct LogIndexTests {
    private let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func entry(_ offset: TimeInterval, app: String = "Safari", host: String = "apple.com", port: UInt16 = 443, action: RuleAction = .allow,
                       reason: String = "Rule", route: RouteOutcome? = nil, startedFrom: [String] = []) -> LogEntry {
        LogEntry(at: start.addingTimeInterval(offset), appID: "com.example.\(app)", appName: app, action: action, host: host, ip: "192.0.2.\(port % 200)", port: port,
                 transport: port == 53 ? .udp : .tcp, direction: .outgoing, interface: "en0", country: "PL", reason: reason, pid: 7, localPort: 50_000,
                 ruleID: UUID(), bundleID: "com.example.\(app)", path: "/Applications/Żółw.app", signature: "Signed", userID: port == 80 ? nil : 501,
                 startedBy: "/sbin/launchd", route: route, startedFrom: startedFrom)
    }

    private func filled() async throws -> (Store, LogIndex) {
        let store = try Store(location: .memory), index = LogIndex()
        try await store.append(log: [
            entry(0), entry(1, app: "mail", host: "imap.example.org", port: 993), entry(2, host: "50%_off.example", port: 80, action: .deny),
            entry(3, app: "dig", host: "one.one.one.one", port: 53, reason: InspectionReport.dropReasonPrefixes[0] + " odd"),
            entry(4, app: "curl", port: 8_443, route: RouteOutcome(kind: .via, target: "utun4"),
                  startedFrom: ["/bin/zsh", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"]),
        ])
        try await store.refresh(index, last: nil)
        return (store, index)
    }

    @Test("an entry has as many texts as the Rust log keeps")
    func textCountMatchesRust() {
        #expect(LogIndex.textCount == LogIndex.rustTextCount)
    }

    @Test("an entry comes back as the database gives it")
    func wholeEntries() async throws {
        let (store, index) = try await filled()
        let stored = try await store.logEntries(LogQuery(), since: .distantPast)
        #expect(stored.count == 5)
        #expect(index.select(LogQuery()).ids.compactMap(index.entry) == stored)
        #expect(index.entry(99) == nil)
    }

    @Test("finds what the database finds", arguments: [
        LogQuery(action: .deny), LogQuery(text: "SAFARI"), LogQuery(text: " example "), LogQuery(text: "%_"), LogQuery(text: "443"), LogQuery(text: "192.0.2"),
        LogQuery(text: "nothing"), LogQuery(text: "zsh"), LogQuery(text: "Utilities/Term"), LogQuery(routed: true), LogQuery(droppedByInspection: true),
        LogQuery(criteria: [LogCriterion(field: .application, value: "mail"), LogCriterion(field: .application, value: "dig")]),
        LogQuery(criteria: [LogCriterion(field: .port, value: "443"), LogCriterion(field: .port, value: "53"), LogCriterion(field: .transport, value: "udp")]),
        LogQuery(action: .allow, text: "e", criteria: [LogCriterion(field: .country, value: "PL"), LogCriterion(field: .interface, value: "en0")]),
        LogQuery(criteria: [LogCriterion(field: .host, value: "apple.com"), LogCriterion(field: .reason, value: "Rule")]),
        LogQuery(criteria: [LogCriterion(field: .address, value: "192.0.2.1")]), LogQuery(criteria: [LogCriterion(field: .direction, value: "incoming")]),
    ])
    func sameAsDatabase(query: LogQuery) async throws {
        let (store, index) = try await filled()
        #expect(index.select(query).ids == (try await store.logEntries(query, since: .distantPast)).map(\.id))
        let since = start.addingTimeInterval(1), until = start.addingTimeInterval(3)
        #expect(index.select(query, since: since, until: until).ids == (try await store.logEntries(query, since: since, until: until)).map(\.id))
    }

    @Test("takes the search of the Network Monitor", arguments: [
        ("app:safari port:https", [1]), ("host:example.org", [2]), ("country:Poland verdict:deny", [3]), ("country:Germany", []),
        ("proto:udp OR port:8443", [5, 4]), ("ip:192.0.2.0/24 -app:safari", [5, 4, 2]), ("interface:!en0", []), ("app:", [5, 4, 3, 2, 1]), ("network:internet app:mail", [2]),
        ("app:żółw verdict:deny", [3]), ("zsh", [5]), ("TERMINAL", [5]), ("-zsh", [4, 3, 2, 1]), ("utilities", [5]), ("fish", []), ("app:zsh", []),
    ] as [(String, [Int64])])
    func searches(text: String, expected: [Int64]) async throws {
        let (_, index) = try await filled()
        #expect(index.select(LogQuery(text: text)).ids == expected)
    }

    @Test("sorts by a column, the newest first among equals")
    func sorting() async throws {
        let (_, index) = try await filled()
        func apps(_ order: LogIndex.Order, ascending: Bool) -> [String] { index.select(LogQuery(), order: order, ascending: ascending).ids.compactMap { index.entry($0)?.appName } }
        #expect(apps(.application, ascending: true) == ["curl", "dig", "mail", "Safari", "Safari"])
        #expect(apps(.port, ascending: false) == ["curl", "mail", "Safari", "Safari", "dig"])
        #expect(index.select(LogQuery(), order: .application, ascending: true).ids.suffix(2) == [3, 1])
    }

    @Test("a refresh follows new entries, late routes and removals")
    func refreshing() async throws {
        let (store, index) = try await filled()
        let now = start.addingTimeInterval(5)
        try await store.append(log: [entry(6, app: "new")])
        try await store.setRoute(RouteOutcome(kind: .blocked, target: "utun4"), appID: "com.example.mail", host: "imap.example.org", transport: .tcp, direction: .outgoing,
                                 port: 993, now: now)
        func isSame() async throws -> Bool { index.select(LogQuery()).ids.compactMap(index.entry) == (try await store.logEntries(LogQuery(), since: .distantPast)) }
        try await store.refresh(index, last: now)
        #expect(index.count == 6)
        #expect(try await isSame())

        try await store.pruneLog(before: start.addingTimeInterval(1.5))
        try await store.refresh(index, last: now)
        #expect(index.count == 4)
        #expect(try await isSame())

        let gone = Connection(app: AppIdentity(name: "dig", bundleID: "com.example.dig", path: "/usr/bin/dig", signing: CodeSigning(kind: .adHoc)),
                              endpoint: Endpoint(host: "one.one.one.one", ip: "1.1.1.1", port: 53, transport: .udp), verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "Rule"))
        #expect(gone.app.id == "com.example.dig")
        try await store.deleteHistory(of: [gone])
        try await store.refresh(index, last: now)
        #expect(index.count == 3)
        #expect(try await isSame())

        try await store.clearHistory()
        try await store.append(log: [entry(7, app: "after")])
        try await store.refresh(index, last: now)
        #expect(index.count == 1)
        #expect(try await isSame())
    }

    @Test("removing the newest entries and adding as many shows the new ones, not the removed")
    func refreshAfterRemovingTheNewest() async throws {
        let (store, index) = try await filled()
        func isSame() async throws -> Bool {
            index.select(LogQuery()).ids.compactMap(index.entry) == (try await store.logEntries(LogQuery(), since: .distantPast, limit: .max))
        }
        let newest = Connection(app: AppIdentity(name: "curl", bundleID: "com.example.curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .adHoc)),
                                endpoint: Endpoint(host: "apple.com", ip: "192.0.2.43", port: 8_443, transport: .tcp),
                                verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "Rule"))
        try await store.deleteHistory(of: [newest])
        try await store.append(log: [entry(6, app: "after")])
        #expect(try await store.latestLogSeq() == 5)
        try await store.refresh(index, last: start.addingTimeInterval(6))
        #expect(index.count == 5)
        #expect(index.select(LogQuery()).ids.compactMap(index.entry).contains { $0.appName == "curl" } == false)
        #expect(try await isSame())

        try await store.deleteHistory(of: [])
        try await store.append(log: [entry(7, app: "later")])
        try await store.refresh(index, last: start.addingTimeInterval(7))
        #expect(try await isSame())
    }

    @Test("pruning by time entries that are newest by number reads the log anew")
    func pruneOfTheNewestByNumber() async throws {
        let (store, index) = try await filled()
        func isSame() async throws -> Bool {
            index.select(LogQuery()).ids.compactMap(index.entry) == (try await store.logEntries(LogQuery(), since: .distantPast, limit: .max))
        }
        try await store.append(log: [entry(-100, app: "early")])
        try await store.refresh(index, last: start)
        try await store.pruneLog(before: start.addingTimeInterval(-50))
        try await store.append(log: [entry(8, app: "later")])
        try await store.refresh(index, last: start.addingTimeInterval(8))
        #expect(index.select(LogQuery()).ids.compactMap(index.entry).contains { $0.appName == "early" } == false)
        #expect(try await isSame())

        try await store.append(log: [entry(-90, app: "early again")])
        try await store.refresh(index, last: start.addingTimeInterval(8))
        try await store.pruneLog(before: start.addingTimeInterval(-50))
        try await store.refresh(index, last: start.addingTimeInterval(8))
        #expect(try await isSame())
    }

    @Test("a route on an old entry is read again by its number, whatever the clock says")
    func routesFollowTheEntryNotTheClock() async throws {
        let (store, index) = try await filled()
        func isSame() async throws -> Bool {
            index.select(LogQuery()).ids.compactMap(index.entry) == (try await store.logEntries(LogQuery(), since: .distantPast, limit: .max))
        }
        let late = start.addingTimeInterval(86_400)
        try await store.setRoute(RouteOutcome(kind: .blocked, target: "utun4"), appID: "com.example.mail", host: "imap.example.org", transport: .tcp, direction: .outgoing,
                                 port: 993, now: start.addingTimeInterval(2))
        try await store.refresh(index, last: late)
        #expect(index.entry(2)?.route?.kind == .blocked)
        #expect(try await isSame())

        let bulk = 4_097
        try await store.append(log: (0..<bulk).map { _ in entry(3, app: "bulk", port: 1) })
        for _ in 0..<bulk {
            try await store.setRoute(RouteOutcome(kind: .via, target: "utun1"), appID: "com.example.bulk", host: "apple.com", transport: .tcp, direction: .outgoing,
                                     port: 1, now: start.addingTimeInterval(3))
        }
        try await store.setRoute(RouteOutcome(kind: .via, target: "en1"), appID: "com.example.Safari", host: "apple.com", transport: .tcp, direction: .outgoing,
                                 port: 443, now: start.addingTimeInterval(1))
        try await store.refresh(index, last: start)
        #expect(index.entry(1)?.route?.target == "en1")
        #expect(try await isSame())
    }

    @Test("times with a real log", .enabled(if: ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DB"] != nil))
    func times() async throws {
        let store = try Store(location: .file(URL(fileURLWithPath: ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DB"] ?? ""))), index = LogIndex()
        func time<T>(_ name: String, _ work: () async throws -> T) async rethrows -> T {
            let start = ContinuousClock.now
            let result = try await work()
            print("LOG \(name): \((ContinuousClock.now - start) / .milliseconds(1)) ms")
            return result
        }
        try await time("read all") { try await store.refresh(index, last: nil) }
        try await time("read all again") { let other = LogIndex(); try await store.refresh(other, last: nil) }
        print("LOG entries \(index.count)")
        try await time("read what is new") { try await store.refresh(index, last: index.select(LogQuery()).ids.first.flatMap(index.entry)?.at) }
        let queries: [(String, LogQuery)] = [("everything", LogQuery()), ("text", LogQuery(text: "apple")), ("rare text", LogQuery(text: "zzzz")), ("blocked", LogQuery(action: .deny))]
        for (name, query) in queries {
            let rust = await time("\(name), Rust") { index.select(query) }
            let first = try await time("\(name), database, 1000") { try await store.logEntries(query, since: .distantPast, limit: 1000) }
            _ = try await time("\(name), database, all") { try await store.logEntries(query, since: .distantPast, limit: .max) }
            #expect(Array(rust.ids.prefix(1000)) == first.map(\.id))
        }
        _ = try await time("everything, database, all, as Swift read it") { try await store.logEntriesAsSwift(LogQuery(), since: .distantPast, limit: .max) }
        for order in [LogIndex.Order.application, .host, .port] { _ = await time("by \(order)") { index.select(LogQuery(), order: order) } }
        _ = await time("40 entries") { index.select(LogQuery()).ids.prefix(40).compactMap(index.entry) }
    }
}
