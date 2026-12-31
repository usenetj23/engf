import Foundation
@testable import ENGFCore

extension Store {
    func saveAsSwift(connections: [Connection]) throws {
        let db = try rawDatabase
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

    func fillConnectionColumnsAsSwift(batch: Int = 500) async throws -> Int {
        let db = try rawDatabase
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

    func loadConnectionsAsSwift(since: Date, skipped: inout Int) throws -> [Connection] {
        let db = try rawDatabase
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
                .blob(try encoder.encode(KeptVerdict(verdict: c.verdict, refusals: c.refusals))), try optionalBlob(c.identifiedProtocol), try optionalBlob(c.route)]
    }

    private func optionalBlob<T: Encodable>(_ value: T?) throws -> SQLValue {
        guard let value else { return .null }
        return .blob(try encoder.encode(value))
    }
}

private struct KeptVerdict: Codable {
    var verdict: Verdict
    var refusals: Refusals?

    private enum Key: CodingKey { case refusals }

    init(verdict: Verdict, refusals: Refusals?) { (self.verdict, self.refusals) = (verdict, refusals) }

    init(from decoder: Decoder) throws {
        verdict = try Verdict(from: decoder)
        refusals = try decoder.container(keyedBy: Key.self).decodeIfPresent(Refusals.self, forKey: .refusals)
    }

    func encode(to encoder: Encoder) throws {
        try verdict.encode(to: encoder)
        var container = encoder.container(keyedBy: Key.self)
        try container.encodeIfPresent(refusals, forKey: .refusals)
    }
}

private struct ColumnReader {
    let decoder: JSONDecoder
    var apps: [Data: AppIdentity] = [:]
    var places: [Data: GeoLocation] = [:]
    var interfaces: [Data: NetworkInterface] = [:]
    var verdicts: [Data: KeptVerdict] = [:]

    mutating func connection(_ r: SQLRow) -> Connection? {
        guard let app = Self.decoded(r, 3, &apps, decoder), let interface = Self.decoded(r, 14, &interfaces, decoder), let kept = Self.decoded(r, 24, &verdicts, decoder),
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
                           establishedAt: r.isNull(21) ? nil : r.date(21), isLive: r.int(22) != 0, pid: pid, verdict: kept.verdict)
        c.refusals = kept.refusals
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
    func saveAppsAsSwift(_ apps: [AppIdentity]) throws {
        let db = try rawDatabase
        try db.transaction {
            for a in apps {
                try db.run("INSERT INTO apps (id, json) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET json = excluded.json", [.text(a.id), .blob(try encoder.encode(a))])
            }
        }
    }

    func saveAsSwift(evidence sealed: Data, id: String, findingID: String, at: Date, now: Date, retentionDays: Int) throws {
        let db = try rawDatabase
        try db.run("INSERT OR REPLACE INTO evidence (id, finding_id, at, size, sealed) VALUES (?, ?, ?, ?, ?)",
                   [.text(id), .text(findingID), .date(at), .int(sealed.count), .blob(sealed)])
        let entries = try db.query("SELECT id, at, size FROM evidence", []) { EvidencePolicy.Entry(id: $0.text(0), at: $0.date(1), size: Int($0.int(2))) }
        for id in EvidencePolicy.expired(entries, now: now, days: retentionDays, maximumBytes: EvidencePolicy.maximumTotalBytes) {
            try db.run("DELETE FROM evidence WHERE id = ?", [.text(id)])
        }
    }

    func forgetColumns(every: Int) throws { try rawDatabase.run("UPDATE connections SET layout = 0 WHERE rowid % ? = 0", [.int(every)]) }
}

extension Store {
    func loadConnectionsAsSwift(since: Date) throws -> [Connection] {
        var skipped = 0
        return try loadConnectionsAsSwift(since: since, skipped: &skipped)
    }
}
