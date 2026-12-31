import Foundation
import Testing
@testable import ENGFCore

@Suite("Saving the history") struct HistoryWriteTests {
    private static let dumps: [StaticString] = [
        "SELECT quote(seq) || quote(at) || quote(app_id) || quote(app_name) || quote(action) || quote(host) || quote(ip) || quote(port) || quote(protocol) || quote(direction) || quote(interface) || quote(country) || quote(reason) || quote(pid) || quote(local_port) || quote(rule_id) || quote(bundle_id) || quote(path) || quote(signature) || quote(user_id) || quote(started_by) || quote(route_kind) || quote(route_target) || quote(route_rule_id) || hex(started_chain) || hex(host) FROM connection_log ORDER BY seq",
        "SELECT quote(resolution) || ' ' || quote(bucket_start) || ' ' || hex(app_id) || quote(bytes_in) || ' ' || quote(bytes_out) || ' ' || quote(connections) || ' ' || quote(denied) FROM traffic_buckets ORDER BY resolution, bucket_start, app_id",
        "SELECT quote(resolution) || ' ' || quote(bucket_start) || ' ' || quote(flow) || ' ' || quote(bytes_in) || ' ' || quote(bytes_out) || ' ' || quote(opened) FROM flow_traffic ORDER BY resolution, bucket_start, flow",
        "SELECT hex(app_id) || quote(day) || ' ' || quote(hellos) || ' ' || quote(legacy) || ' ' || quote(tls13) || ' ' || quote(post_quantum) || ' ' || quote(ech) FROM tls_posture ORDER BY app_id, day",
        "SELECT quote(id) || ' ' || quote(app_id) || ' ' || quote(host) || ' ' || quote(country_code) || ' ' || quote(action) || ' ' || quote(connection_count) || ' ' || quote(bytes_in) || ' ' || quote(bytes_out) || ' ' || quote(last_seen) || ' ' || quote(json) || ' ' || quote(layout) || ' ' || quote(app) || ' ' || quote(endpoint_host) || ' ' || quote(ip) || ' ' || quote(port) || ' ' || quote(transport) || ' ' || quote(geo) || ' ' || quote(on_local_subnet) || ' ' || quote(on_link) || ' ' || quote(on_broadcast) || ' ' || quote(local_port) || ' ' || quote(direction) || ' ' || quote(interface) || ' ' || quote(state) || ' ' || quote(sent) || ' ' || quote(received) || ' ' || quote(first_seen) || ' ' || quote(established_at) || ' ' || quote(is_live) || ' ' || quote(pid) || ' ' || quote(verdict) || ' ' || quote(identified) || ' ' || quote(route) FROM connections ORDER BY id",
        "SELECT quote(id) || ' ' || quote(json) FROM apps ORDER BY id",
        "SELECT quote(id) || ' ' || quote(finding_id) || ' ' || quote(at) || ' ' || quote(size) || ' ' || quote(sealed) FROM evidence ORDER BY id",
    ]

    private struct Made {
        var random: AddressDifferentialTests.Random
        var start = Date(timeIntervalSince1970: 1_800_000_000)
        let apps = ["com.example.one", "com.example.two", "/usr/bin/tool", "e\u{301}\u{0}\u{1F600}"]
        let hosts = ["a.example", "b.example", "%_\\.example", "żółw\u{0}.example", ""]

        mutating func one<T>(_ values: [T]) -> T { values[Int.random(in: 0..<values.count, using: &random)] }
        mutating func number(_ range: ClosedRange<Int>) -> Int { Int.random(in: range, using: &random) }
        mutating func time() -> Date { start.addingTimeInterval(Double(number(0...864_000)) + Double.random(in: 0..<1, using: &random)) }
        mutating func big() -> UInt64 { one([0, 1, UInt64(Int64.max), .max, UInt64(number(0...1_000_000))]) }

        mutating func route() -> RouteOutcome {
            RouteOutcome(kind: one([.via, .blocked, .direct]), target: one(["utun4", "", "en1"]), ruleID: one([nil, UUID()]))
        }

        mutating func entry() -> LogEntry {
            LogEntry(at: time(), appID: one(apps), appName: one(apps), action: one([.allow, .deny]), host: one(hosts), ip: one(["192.0.2.1", "2001:db8::1", ""]),
                     port: one([0, 53, 443, .max]), transport: one([.tcp, .udp]), direction: one([.incoming, .outgoing]), interface: one(["en0", ""]), country: one(["PL", ""]),
                     reason: one(["Rule", InspectionReport.dropReasonPrefixes[1] + " odd"]), pid: one([0, 7, .max, -1]), localPort: one([0, 443, 50_000]), ruleID: one([nil, UUID()]),
                     bundleID: one(apps), path: one(apps), signature: one(["Signed", ""]), userID: one([nil, 0, 501, .max]), startedBy: one(["", "/bin/zsh"]),
                     route: one([nil, nil, route()]), startedFrom: one([[], ["/bin/zsh", "/sbin/launchd"], ["/tmp/a\nb"]]))
        }

        mutating func traffic() -> TrafficLedger.Row {
            .init(resolution: one(TrafficResolution.allCases), bucketStart: number(0...20) * 3_600, appID: one(apps),
                  cell: .init(bytesIn: big(), bytesOut: big(), connections: number(0...9), denied: number(0...9)))
        }

        mutating func flow(_ connections: [Connection]) -> FlowTraffic.Row {
            let key = FlowTraffic.key(one(connections).id)
            return .init(resolution: one(TrafficResolution.allCases), start: number(0...20) * 3_600, flow: one([key, FlowTraffic.refusedKey(key), .max]), received: big(), sent: big(),
                         opened: UInt32(number(0...9)))
        }

        mutating func posture() -> TlsPostureLedger.Row {
            .init(appID: one(apps), day: TlsPostureLedger.day(start) - number(-3...TlsPostureLedger.retentionDays + 5),
                  counts: .init(hellos: number(0...9), legacy: number(0...9), tls13: number(0...9), postQuantum: number(0...9), ech: number(0...9)))
        }

        mutating func connection(_ number: Int) -> Connection {
            var connection = Connection(app: AppIdentity(name: "One", bundleID: one(apps), path: "/One", signing: CodeSigning(kind: .adHoc)),
                                        endpoint: Endpoint(host: one(hosts + ["c\(number).example"]), ip: "192.0.2.1", port: one([53, 443]), transport: one([.tcp, .udp]), localPort: one([nil, 443])),
                                        verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "Rule"))
            connection.lastSeen = time()
            return connection
        }
    }

    private struct Tally { var writes = 0, routes = 0, found = 0 }

    private static func run(_ url: URL, _ otherURL: URL, _ made: Made, rounds: Int, comparing: Int, retention: Int, keeping: ClosedRange<Int>, clearing: Int) async throws -> Tally {
        let library = try Store(location: .file(url)), swift = try Store(location: .file(otherURL)), index = LogIndex()
        var made = made, last: Date?, tally = Tally()
        func isSame() throws {
            for sql in dumps {
                let ours = try SQLiteDatabase(path: url.path, isReadOnly: true).query(sql) { $0.text(0) }
                #expect(try ours == SQLiteDatabase(path: otherURL.path, isReadOnly: true).query(sql) { $0.text(0) })
            }
        }
        for round in 0..<rounds {
            let connections = (0..<6).map { made.connection($0) }
            try await library.save(connections: connections)
            try await swift.saveAsSwift(connections: connections)
            try await library.saveApps(connections.map(\.app))
            try await swift.saveAppsAsSwift(connections.map(\.app))
            let sealed = Data((0..<made.one([0, 1, 5_000])).map { _ in UInt8(made.number(0...255)) }), id = made.one(made.hosts), seen = made.time()
            try await library.save(evidence: sealed, id: id, findingID: made.apps[round % 2], at: seen, now: made.start.addingTimeInterval(864_000), retentionDays: 5)
            try await swift.saveAsSwift(evidence: sealed, id: id, findingID: made.apps[round % 2], at: seen, now: made.start.addingTimeInterval(864_000), retentionDays: 5)
            if round % 10 == 7 {
                for store in [library, swift] { try await store.forgetColumns(every: 3) }
                #expect(try await library.loadConnections(since: .distantPast) == swift.loadConnectionsAsSwift(since: .distantPast))
                #expect(try await library.fillConnectionColumns(batch: 50) == swift.fillConnectionColumnsAsSwift(batch: 50))
            }
            let entries = (0..<20).map { _ in made.entry() }, traffic = (0..<12).map { _ in made.traffic() }, flows = (0..<12).map { _ in made.flow(connections) }
            let postures = (0..<6).map { _ in made.posture() }
            try await library.append(log: entries)
            try await swift.putAsSwift(log: entries)
            try await library.save(trafficRows: traffic)
            try await swift.putAsSwift(trafficRows: traffic)
            try await library.save(flowRows: flows)
            try await swift.putAsSwift(flowRows: flows)
            try await library.save(tlsPosture: postures, now: made.start)
            try await swift.putAsSwift(tlsPosture: postures, now: made.start)

            let e = made.one(entries), route = made.route(), since = made.one([.distantPast, e.at, e.at.addingTimeInterval(1)]), now = e.at.addingTimeInterval(Double(made.one([1, 119, 121])))
            try await library.setRoute(route, appID: e.appID, host: e.host, transport: e.transport, direction: e.direction, port: e.port, since: since, now: now)
            try await swift.setRouteAsSwift(route, appID: e.appID, host: e.host, transport: e.transport, direction: e.direction, port: e.port, since: since, now: now)
            tally.routes += try await library.logEntries(after: library.latestLogSeq() - 200, limit: .max).count { $0.route == route }

            let cutoffs: [TrafficResolution: Int] = [.minute: made.number(0...5) * 3_600, .day: made.number(0...5) * 3_600]
            switch round % 6 {
            case 1:
                try await library.deleteHistory(of: Array(connections.prefix(3)))
                try await swift.deleteHistoryAsSwift(of: Array(connections.prefix(3)))
            case 2:
                try await library.pruneFlowRows(before: cutoffs)
                try await swift.pruneFlowRowsAsSwift(before: cutoffs)
            case 3:
                let rows = [made.traffic()], now = made.start.addingTimeInterval(Double(made.number(5...8)) * 86_400)
                try await library.pruneHistory(now: now, connectionRetentionDays: retention, ledgerCutoffs: cutoffs, rolledUp: rows)
                try await swift.pruneHistoryAsSwift(now: now, connectionRetentionDays: retention, ledgerCutoffs: cutoffs, rolledUp: rows)
            case 4 where round > 30:
                let keeping = made.number(keeping)
                try await library.pruneLog(before: .distantPast, keeping: keeping)
                try await swift.pruneLogAsSwift(before: .distantPast, keeping: keeping)
            case 5 where round == clearing:
                try isSame()
                try await library.clearHistory()
                try await swift.clearHistoryAsSwift()
            default: break
            }
            tally.writes += [7, 8, 8, 8, 8, 7][round % 6]

            let shown = made.one([.distantPast, made.time()])
            #expect(try await library.loadConnections(since: shown) == swift.loadConnectionsAsSwift(since: shown))
            #expect(try await library.trafficRows() == swift.trafficRowsAsSwift())
            #expect(try await library.flowRows() == swift.flowRowsAsSwift())
            #expect(try await library.tlsPostureRows(now: made.start) == swift.tlsPostureRowsAsSwift(now: made.start))
            let query = made.one([LogQuery(), LogQuery(action: .deny), LogQuery(text: "%_\\"), LogQuery(text: "zsh"), LogQuery(routed: true), LogQuery(droppedByInspection: true),
                                  LogQuery(criteria: [LogCriterion(field: .port, value: "443"), LogCriterion(field: .country, value: "PL")])])
            let from = made.one([.distantPast, made.time()]), until = made.one([.distantFuture, made.time()]), limit = made.one([10, .max]), offset = made.number(0...3)
            let ours = try await library.logEntries(query, since: from, until: until, limit: limit, offset: offset)
            #expect(try await ours == swift.logEntriesAsSwift(query, since: from, until: until, limit: limit, offset: offset))
            tally.found += ours.count

            try await library.refresh(index, last: last)
            last = made.start
            guard round % comparing == comparing - 1 || round == rounds - 1 else { continue }
            try isSame()
            let all = try await library.logEntries(after: 0, limit: .max)
            #expect(index.select(LogQuery()).ids.sorted() == all.map(\.id))
            #expect(index.count == all.count)
            for entry in all.suffix(40) {
                let held = try #require(index.entry(entry.id))
                #expect(held == entry || entry.route?.target.isEmpty == true && held.host == entry.host)
            }
        }
        return tally
    }

    @Test func theLibraryWritesAndReadsWhatSwiftDid() async throws {
        let (dir, url) = try StoreFaultTests.fileStore(), (other, otherURL) = try StoreFaultTests.fileStore()
        defer { for dir in [dir, other] { try? FileManager.default.removeItem(at: dir) } }
        let tally = try await Self.run(url, otherURL, Made(random: AddressDifferentialTests.Random(state: 11)), rounds: 60, comparing: 1, retention: 7, keeping: 5...200, clearing: 29)
        #expect(tally.routes > 10 && tally.found > 100)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_HISTORY_TRIAL"] != nil)) func aCopyIsSavedAlike() async throws {
        let copy = try #require(ProcessInfo.processInfo.environment["ENGF_HISTORY_TRIAL"])
        #expect(SavedSetupCopyTests.problem(with: copy) == nil)
        let folder = URL(fileURLWithPath: copy).deletingLastPathComponent().appendingPathComponent("trial-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let files = ["library.sqlite", "swift.sqlite"].map(folder.appendingPathComponent)
        for file in files { try FileManager.default.copyItem(atPath: copy, toPath: file.path) }
        let made = Made(random: AddressDifferentialTests.Random(state: 17), start: Date().addingTimeInterval(-864_000))
        let tally = try await Self.run(files[0], files[1], made, rounds: 90, comparing: 15, retention: 30, keeping: 100_000...200_000, clearing: -1)
        #expect(tally.writes >= 500)
        let library = try Store(location: .file(files[0])), clock = ContinuousClock()
        for _ in 0..<2 {
            let ours = try await clock.measure { _ = try await library.loadConnections(since: .distantPast) }
            let before = try await clock.measure { _ = try await library.loadConnectionsAsSwift(since: .distantPast) }
            print("HISTORY connections read in \(ours), as Swift did \(before)")
        }
        print("HISTORY writes \(tally.writes), routes \(tally.routes), found \(tally.found), entries \(try await Store(location: .file(files[0])).logEntries(after: 0, limit: .max).count)")
    }

    @Test func theLogCanBeAskedWhileItIsFilled() async throws {
        let store = try Store(location: .memory), size = 60_000
        var made = Made(random: AddressDifferentialTests.Random(state: 12))
        let some = (0..<500).map { _ in made.entry() }
        try await store.append(log: (0..<size).map { some[$0 % some.count] })
        var between = 0
        for _ in 0..<20 where between == 0 {
            let fresh = LogIndex()
            let filling = Task.detached { try await store.refresh(fresh, last: nil) }
            var count = 0
            while count < size {
                let ids = fresh.select(LogQuery()).ids
                #expect(ids.count >= count && Set(ids) == Set((0..<ids.count).map { Int64($0 + 1) }))
                count = ids.count
                if count > 0, count < size { between += 1 }
                await Task.yield()
            }
            try await filling.value
        }
        #expect(between > 0)
    }

    @Test func aFailedWriteLeavesNothingAndSaysWhy() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        var made = Made(random: AddressDifferentialTests.Random(state: 13))
        try SQLiteDatabase(path: url.path).execute("CREATE TRIGGER refuse BEFORE INSERT ON connection_log WHEN NEW.host = 'refused.example' BEGIN SELECT RAISE(ABORT, 'injected failure'); END")
        var entries = (0..<5).map { _ in made.entry() }
        entries[3].host = "refused.example"
        await #expect { try await store.append(log: entries) } throws: { ($0 as? SQLiteError)?.message == "injected failure" }
        #expect(try await store.latestLogSeq() == 0)
        try await store.append(log: Array(entries.prefix(3)))
        #expect(try await store.latestLogSeq() == 3)
    }
}
