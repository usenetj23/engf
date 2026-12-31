import Foundation
import Testing
@testable import ENGFCore

extension Store {
    func connectionsFromJSON() throws -> [String: Connection] {
        let list = try rawDatabase.query("SELECT json FROM connections", []) { try decoder.decode(Connection.self, from: $0.data(0)) }
        return Dictionary(uniqueKeysWithValues: list.map { ($0.id, $0) })
    }

    func saveAsOlderBuild(_ c: Connection) throws {
        try rawDatabase.run("INSERT INTO connections (id, app_id, host, country_code, action, connection_count, bytes_in, bytes_out, last_seen, json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET action = excluded.action, connection_count = excluded.connection_count, bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, last_seen = excluded.last_seen, country_code = excluded.country_code, json = excluded.json",
                   [.text(c.id), .text(c.app.id), .text(c.endpoint.displayHost), .optionalText(c.endpoint.geo?.countryCode),
                    .text(c.verdict.action.rawValue), .int(c.connectionCount), .int(Int64(clamping: c.bytesReceived)),
                    .int(Int64(clamping: c.bytesSent)), .date(c.lastSeen), .blob(try encoder.encode(c))])
    }

    func layouts() throws -> [String: Int64] {
        Dictionary(uniqueKeysWithValues: try rawDatabase.query("SELECT id, layout FROM connections", []) { ($0.text(0), $0.int(1)) })
    }

    func spoilJSON() throws {
        try rawDatabase.run("UPDATE connections SET json = X'00', layout = layout + 1", [])
    }

    func setTransportColumn(_ value: String, id: String) throws {
        try rawDatabase.run("UPDATE connections SET transport = ? WHERE id = ?", [.text(value), .text(id)])
    }
}

@Suite("Connection history columns")
struct ConnectionColumnsTests {
    static func fixtures(now: Date = Date(timeIntervalSince1970: 1_797_000_000.123_456)) -> [Connection] {
        let responsible = ResponsibleApp(name: "Terminal", bundleID: "com.apple.Terminal", path: "/System/Applications/Utilities/Terminal.app",
                                         signing: CodeSigning(kind: .appleSystem, identifier: "com.apple.Terminal"))
        var helper = AppIdentity(name: "Helper", bundleID: "com.example.helper", path: "/Applications/Example.app/Contents/Helpers/Helper",
                                 helperName: "Helper", helperBundleID: "com.example.helper", signing: .developer("Example", team: "TEAM1"),
                                 groupNames: ["Work"])
        helper.responsible = responsible
        helper.userID = 501
        let apps = [helper, AppIdentity(name: "curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .appleSystem)),
                    AppIdentity(name: "Unsigned", path: "/tmp/tool", signing: CodeSigning(kind: .unsigned))]
        let geo = GeoLocation(city: "Zürich", country: "Switzerland", countryCode: "CH", latitude: 47.37, longitude: 8.54, region: "ZH")
        var list: [Connection] = []
        for i in 0..<48 {
            let direction: TrafficDirection = i % 3 == 0 ? .incoming : .outgoing
            var endpoint = Endpoint(host: i % 4 == 0 ? nil : "host\(i).example.com", ip: i % 2 == 0 ? "203.0.113.\(i)" : "2001:db8::\(i)",
                                    port: UInt16(400 + i), transport: TransportProtocol.allCases[i % TransportProtocol.allCases.count],
                                    geo: i % 5 == 0 ? nil : (i % 7 == 0 ? .local : geo),
                                    onLocalSubnet: i % 3 == 0 ? nil : i % 2 == 0, localPort: i % 2 == 0 ? UInt16(50_000 + i) : nil,
                                    onLink: i % 4 == 1 ? true : nil, onBroadcast: i % 6 == 2 ? false : nil)
            if i == 9 { endpoint.host = "Mixed.Case.Example." }
            let seen = now.addingTimeInterval(-Double(i) * 37.25)
            let source: Verdict.Source = i % 2 == 0 ? .rule(UUID()) : (i % 3 == 0 ? .blocklist(id: UUID(), entry: "ads.example") : .modeDefault(.alert))
            var c = Connection(app: apps[i % apps.count], endpoint: endpoint, direction: direction,
                               interface: i % 2 == 0 ? .wifi : NetworkInterface(name: "utun\(i)", kind: .vpn),
                               state: [ConnectionState.established, .closed, .blocked, .datagram][i % 4],
                               bytesSent: i == 5 ? UInt64.max : UInt64(i * 1_000), bytesReceived: UInt64(i) << 40,
                               connectionCount: i + 1, firstSeen: seen.addingTimeInterval(-3_600.5), lastSeen: seen,
                               establishedAt: i % 2 == 0 ? seen.addingTimeInterval(-10) : nil, isLive: i % 5 == 0,
                               pid: i % 4 == 3 ? nil : Int32(100 + i),
                               verdict: Verdict(action: i % 6 == 0 ? .deny : .allow, source: source, reason: "Reason \(i % 4)",
                                                wouldHave: i % 8 == 0 ? .deny : nil))
            if i % 3 == 1 { c.identifiedProtocol = IdentifiedProtocol(kind: .tls, detail: "1.3, h2", serverName: "host\(i).example.com") }
            if i % 5 == 2 { c.startCountingRefusals() }
            if i % 10 == 2 {
                c.refusals?.verdict = Verdict(action: .deny, source: .rule(UUID()), reason: "Then")
                c.refusals?.at = seen.addingTimeInterval(-60)
            }
            if i % 11 == 0 { c.route = RouteOutcome(kind: .via, target: "Proxy", ruleID: UUID()) }
            list.append(c)
        }
        return list
    }

    static let connectionFields: Set<String> = [
        "id", "app", "endpoint", "direction", "interface", "state", "bytesSent", "bytesReceived", "connectionCount",
        "firstSeen", "lastSeen", "establishedAt", "isLive", "pid", "verdict", "refusals", "identifiedProtocol", "route",
    ]
    static let endpointFields: Set<String> = ["host", "ip", "port", "transport", "geo", "onLocalSubnet", "onLink", "onBroadcast", "localPort"]

    @Test func everyStoredFieldHasAColumn() throws {
        let c = try #require(Self.fixtures().first)
        let connection = Set(Mirror(reflecting: c).children.compactMap(\.label))
        let endpoint = Set(Mirror(reflecting: c.endpoint).children.compactMap(\.label))
        #expect(connection == Self.connectionFields, "not read from columns: \(connection.subtracting(Self.connectionFields).sorted())")
        #expect(endpoint == Self.endpointFields, "not read from columns: \(endpoint.subtracting(Self.endpointFields).sorted())")
    }

    @Test func columnsGiveTheSameConnectionsAsJSON() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        try await store.save(connections: Self.fixtures())
        let fromJSON = try await store.connectionsFromJSON()
        let loaded = try await store.loadConnections(since: .distantPast)
        #expect(try await store.connectionsWithoutColumns() == 0)
        #expect(loaded.count == fromJSON.count)
        for c in loaded { #expect(c == fromJSON[c.id], "\(c.id)") }
        #expect(loaded.map(\.lastSeen) == loaded.map(\.lastSeen).sorted(by: >))
    }

    @Test func launchReadsTheColumnsNotTheJSON() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        let list = Self.fixtures()
        try await store.save(connections: list)
        try await store.spoilJSON()
        #expect(Set(try await store.loadConnections(since: .distantPast)) == Set(list))
    }

    @Test func savingAgainKeepsTheColumnsInUse() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        var list = Self.fixtures()
        for round in 0..<3 {
            for i in list.indices { list[i].connectionCount += 1; list[i].bytesSent &+= UInt64(round) }
            try await store.save(connections: list)
            #expect(try await store.layouts().values.allSatisfy { $0 > 0 })
            let loaded = try await store.loadConnections(since: .distantPast)
            #expect(Set(loaded) == Set(list))
        }
    }

    @Test func rowsWrittenWithoutColumnsAreReadFromJSONAndFilledLater() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        let list = Self.fixtures()
        for c in list { try await store.saveAsOlderBuild(c) }
        #expect(try await store.connectionsWithoutColumns() == list.count)
        #expect(Set(try await store.loadConnections(since: .distantPast)) == Set(list))
        #expect(try await store.fillConnectionColumns(batch: 7) == list.count)
        #expect(try await store.connectionsWithoutColumns() == 0)
        #expect(Set(try await store.loadConnections(since: .distantPast)) == Set(list))
        #expect(try await store.fillConnectionColumns() == 0)
    }

    @Test func anOlderBuildsWriteMakesTheRowReadFromJSON() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        var list = Self.fixtures()
        try await store.save(connections: list)
        try await store.save(connections: list)
        list[3].connectionCount = 999
        list[3].verdict = Verdict(action: .deny, source: .oneTimeDecision, reason: "Changed by an older build")
        try await store.saveAsOlderBuild(list[3])
        let layouts = try await store.layouts()
        #expect(layouts[list[3].id] == 0)
        #expect(layouts.filter { $0.value == 0 }.count == 1)
        #expect(Set(try await store.loadConnections(since: .distantPast)) == Set(list))
        try await store.fillConnectionColumns()
        #expect(Set(try await store.loadConnections(since: .distantPast)) == Set(list))
        #expect(try await store.connectionsWithoutColumns() == 0)
    }

    @Test func aColumnThisBuildCannotReadFallsBackToJSON() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        let list = Self.fixtures()
        try await store.save(connections: list)
        try await store.setTransportColumn("sctp", id: list[0].id)
        #expect(Set(try await store.loadConnections(since: .distantPast)) == Set(list))
    }

    @Test func historyAfterTheCutoffOnly() async throws {
        let (dir, url) = try StoreFaultTests.fileStore()
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(url))
        let list = Self.fixtures()
        try await store.save(connections: list)
        let cutoff = list[10].lastSeen
        let loaded = try await store.loadConnections(since: cutoff)
        #expect(Set(loaded.map(\.id)) == Set(list.filter { $0.lastSeen >= cutoff }.map(\.id)))
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_DIFF_DB"] != nil))
    func realDatabaseCopyReadsTheSameFromColumns() async throws {
        let source = try #require(ProcessInfo.processInfo.environment["ENGF_DIFF_DB"])
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("columns-diff-\(UUID().uuidString).sqlite")
        defer { for suffix in ["", "-wal", "-shm"] { try? FileManager.default.removeItem(atPath: url.path + suffix) } }
        try FileManager.default.copyItem(atPath: source, toPath: url.path)
        let store = try Store(location: .file(url))
        let fromJSON = try await store.connectionsFromJSON()
        let filled = try await store.fillConnectionColumns()
        let left = try await store.connectionsWithoutColumns()
        let loaded = try await store.loadConnections(since: .distantPast)
        let mismatches = loaded.filter { $0 != fromJSON[$0.id] }.count
        print("ConnectionColumns real copy: \(fromJSON.count) rows, \(filled) filled, \(left) left on JSON, \(loaded.count) loaded, \(mismatches) mismatches")
        #expect(mismatches == 0)
        #expect(loaded.count == fromJSON.count)
    }
}
