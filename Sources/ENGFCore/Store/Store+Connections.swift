import Foundation

extension Store {
    public func save(connections: [Connection]) throws {
        try db.transaction {
            try db.reusing("INSERT INTO connections (id, app_id, host, country_code, action, connection_count, bytes_in, bytes_out, last_seen, json, layout, app, endpoint_host, ip, port, transport, geo, on_local_subnet, on_link, on_broadcast, local_port, direction, interface, state, sent, received, first_seen, established_at, is_live, pid, verdict, identified, route) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32) ON CONFLICT(id) DO UPDATE SET action = excluded.action, connection_count = excluded.connection_count, bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, last_seen = excluded.last_seen, country_code = excluded.country_code, json = excluded.json, layout = CASE WHEN connections.layout = 1 THEN 2 ELSE 1 END, app = excluded.app, endpoint_host = excluded.endpoint_host, ip = excluded.ip, port = excluded.port, transport = excluded.transport, geo = excluded.geo, on_local_subnet = excluded.on_local_subnet, on_link = excluded.on_link, on_broadcast = excluded.on_broadcast, local_port = excluded.local_port, direction = excluded.direction, interface = excluded.interface, state = excluded.state, sent = excluded.sent, received = excluded.received, first_seen = excluded.first_seen, established_at = excluded.established_at, is_live = excluded.is_live, pid = excluded.pid, verdict = excluded.verdict, identified = excluded.identified, route = excluded.route") { upsert in
                for c in connections {
                    try upsert.run([.text(c.id), .text(c.app.id), .text(c.endpoint.displayHost), .optionalText(c.endpoint.geo?.countryCode),
                                    .text(c.verdict.action.rawValue), .int(c.connectionCount), .int(Int64(clamping: c.bytesReceived)),
                                    .int(Int64(clamping: c.bytesSent)), .date(c.lastSeen), .blob(try encoder.encode(c))] + (try columns(c)))
                }
            }
        }
    }

    @discardableResult
    public func fillConnectionColumns(batch: Int = 500) async throws -> Int {
        var after: Int64 = 0, filled = 0
        while true {
            let rows = try db.query("SELECT rowid, json FROM connections WHERE layout = 0 AND rowid > ? ORDER BY rowid LIMIT ?", [.int(after), .int(batch)]) {
                ($0.int(0), $0.data(1))
            }
            guard let last = rows.last else { return filled }
            after = last.0
            try db.transaction {
                for (rowid, json) in rows {
                    guard let c = try? decoder.decode(Connection.self, from: json) else { continue }
                    try db.run("UPDATE connections SET layout = 1, app = ?1, endpoint_host = ?2, ip = ?3, port = ?4, transport = ?5, geo = ?6, on_local_subnet = ?7, on_link = ?8, on_broadcast = ?9, local_port = ?10, direction = ?11, interface = ?12, state = ?13, sent = ?14, received = ?15, first_seen = ?16, established_at = ?17, is_live = ?18, pid = ?19, verdict = ?20, identified = ?21, route = ?22 WHERE rowid = ?23 AND layout = 0",
                               try columns(c) + [.int(rowid)])
                    filled += 1
                }
            }
            await Task.yield()
        }
    }

    public func connectionsWithoutColumns() throws -> Int {
        Int(try db.query("SELECT COUNT(*) FROM connections WHERE layout = 0", []) { $0.int(0) }.first ?? 0)
    }

    func loadConnections(since: Date) throws -> [Connection] {
        var skipped = 0
        return try loadConnections(since: since, skipped: &skipped)
    }

    func loadConnections(since: Date, skipped: inout Int) throws -> [Connection] {
        var reader = ColumnReader(decoder: decoder)
        var unreadable: [(position: Int, id: String)] = []
        var position = 0
        var failed = 0
        var list = try db.query("SELECT layout, CASE WHEN layout = 0 THEN json END, id, app, endpoint_host, ip, port, transport, geo, on_local_subnet, on_link, on_broadcast, local_port, direction, interface, state, sent, received, connection_count, first_seen, last_seen, established_at, is_live, pid, verdict, identified, route FROM connections WHERE last_seen >= ? ORDER BY last_seen DESC", [.date(since)]) { row -> Connection? in
            defer { position += 1 }
            guard row.int(0) > 0 else {
                if let c = decodeConnection(row.data(1)) { return c }
                failed += 1
                return nil
            }
            if let c = reader.connection(row) { return c }
            unreadable.append((position, row.text(2)))
            return nil
        }
        for (position, id) in unreadable {
            let json = try db.query("SELECT json FROM connections WHERE id = ?", [.text(id)]) { $0.data(0) }
            guard let json = json.first else { continue }
            if let c = decodeConnection(json) { list[position] = c } else { failed += 1 }
        }
        if failed > 0 { storeLog.error("Skipped \(failed, privacy: .public) undecodable history rows") }
        skipped += failed
        return list.compactMap(\.self)
    }

    private func decodeConnection(_ json: Data) -> Connection? { try? decoder.decode(Connection.self, from: json) }

    private func columns(_ c: Connection) throws -> [SQLValue] {
        let e = c.endpoint
        return [.blob(try encoder.encode(c.app)), .optionalText(e.host), .text(e.ip), .int(Int(e.port)), .text(e.transport.rawValue),
                try optionalBlob(e.geo), .optionalBool(e.onLocalSubnet), .optionalBool(e.onLink), .optionalBool(e.onBroadcast),
                e.localPort.map { .int(Int($0)) } ?? .null, .text(c.direction.rawValue), .blob(try encoder.encode(c.interface)),
                .text(c.state.rawValue), .int(Int64(bitPattern: c.bytesSent)), .int(Int64(bitPattern: c.bytesReceived)),
                .date(c.firstSeen), c.establishedAt.map(SQLValue.date) ?? .null, .bool(c.isLive), c.pid.map { .int(Int($0)) } ?? .null,
                .blob(try encoder.encode(c.verdict)), try optionalBlob(c.identifiedProtocol), try optionalBlob(c.route)]
    }

    private func optionalBlob<T: Encodable>(_ value: T?) throws -> SQLValue {
        guard let value else { return .null }
        return .blob(try encoder.encode(value))
    }
}

private struct ColumnReader {
    let decoder: JSONDecoder
    var apps: [Data: AppIdentity] = [:]
    var places: [Data: GeoLocation] = [:]
    var interfaces: [Data: NetworkInterface] = [:]
    var verdicts: [Data: Verdict] = [:]

    mutating func connection(_ r: SQLRow) -> Connection? {
        guard let app = Self.decoded(r, 3, &apps, decoder), let interface = Self.decoded(r, 14, &interfaces, decoder), let verdict = Self.decoded(r, 24, &verdicts, decoder),
              let transport = TransportProtocol(rawValue: r.text(7)), let direction = TrafficDirection(rawValue: r.text(13)),
              let state = ConnectionState(rawValue: r.text(15)), let port = UInt16(exactly: r.int(6)) else { return nil }
        var geo: GeoLocation?
        if !r.isNull(8) {
            guard let g = Self.decoded(r, 8, &places, decoder) else { return nil }
            geo = g
        }
        var endpoint = Endpoint(host: nil, ip: r.text(5), port: port, transport: transport, geo: geo)
        endpoint.host = r.optionalText(4)
        endpoint.onLocalSubnet = r.optionalBool(9)
        endpoint.onLink = r.optionalBool(10)
        endpoint.onBroadcast = r.optionalBool(11)
        if !r.isNull(12) {
            guard let local = UInt16(exactly: r.int(12)) else { return nil }
            endpoint.localPort = local
        }
        var pid: Int32?
        if !r.isNull(23) {
            guard let p = Int32(exactly: r.int(23)) else { return nil }
            pid = p
        }
        var c = Connection(id: r.text(2), app: app, endpoint: endpoint, direction: direction, interface: interface, state: state,
                           bytesSent: UInt64(bitPattern: r.int(16)), bytesReceived: UInt64(bitPattern: r.int(17)),
                           connectionCount: Int(r.int(18)), firstSeen: r.date(19), lastSeen: r.date(20),
                           establishedAt: r.isNull(21) ? nil : r.date(21), isLive: r.int(22) != 0, pid: pid, verdict: verdict)
        if !r.isNull(25) {
            guard let identified = try? decoder.decode(IdentifiedProtocol.self, from: r.data(25)) else { return nil }
            c.identifiedProtocol = identified
        }
        if !r.isNull(26) {
            guard let route = try? decoder.decode(RouteOutcome.self, from: r.data(26)) else { return nil }
            c.route = route
        }
        return c
    }

    private static func decoded<T: Decodable>(_ r: SQLRow, _ column: Int32, _ cache: inout [Data: T], _ decoder: JSONDecoder) -> T? {
        guard !r.isNull(column) else { return nil }
        let bytes = r.data(column)
        if let known = cache[bytes] { return known }
        guard let value = try? decoder.decode(T.self, from: bytes) else { return nil }
        cache[bytes] = value
        return value
    }
}

extension Store {
    public func allowedServers(of appID: String, path: String, limit: Int = ServerWatch.maximumKnown) throws -> [String] {
        let rows = try db.query("SELECT host, ip FROM connection_log WHERE app_id = ?1 AND path = ?2 AND direction = 'outgoing' AND action = 'allow' GROUP BY host, ip ORDER BY MAX(at) DESC LIMIT ?3",
                                [.text(appID), .text(path), .int(Int64(limit))]) { [$0.text(0), $0.text(1)] }
        return rows.flatMap(\.self).filter { !$0.isEmpty }
    }
}
