import Foundation

extension Store {
    public func save(connections: [Connection]) throws {
        try db.transaction {
            try db.run(.saveConnection, for: connections) { c in
                [.text(c.id), .text(c.app.id), .text(c.endpoint.displayHost), .optionalText(c.endpoint.geo?.countryCode),
                 .text(c.verdict.action.rawValue), .int(c.connectionCount), .int(Int64(clamping: c.bytesReceived)),
                 .int(Int64(clamping: c.bytesSent)), .date(c.lastSeen), .blob(try encoder.encode(c))] + (try columns(c))
            }
        }
    }

    @discardableResult
    public func fillConnectionColumns(batch: Int = 500) async throws -> Int {
        var after: Int64 = 0, filled = 0
        while true {
            let rows = try db.query(.unfilledConnections, [.int(after), .int(batch)]) {
                ($0.int(0), $0.data(1))
            }
            guard let last = rows.last else { return filled }
            after = last.0
            try db.transaction {
                for (rowid, json) in rows {
                    guard let c = try? decoder.decode(Connection.self, from: json) else { continue }
                    try db.run(.fillConnection,
                               try columns(c) + [.int(rowid)])
                    filled += 1
                }
            }
            await Task.yield()
        }
    }

    public func connectionsWithoutColumns() throws -> Int {
        Int(try db.query(.unfilledCount, []) { $0.int(0) }.first ?? 0)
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
        var list = try db.query(.connections, [.date(since)]) { row -> Connection? in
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
            let json = try db.query(.connection, [.text(id)]) { $0.data(0) }
            guard let json = json.first else { continue }
            if let c = decodeConnection(json) { list[position] = c } else { failed += 1 }
        }
        if failed > 0 { storeLog.error("Skipped \(failed, privacy: .public) undecodable history rows") }
        skipped += failed
        return list.compactMap(\.self)
    }

    private func decodeConnection(_ json: Data) -> Connection? { try? decoder.decode(Connection.self, from: json) }

    private func columns(_ c: Connection) throws -> [SavedValue] {
        let e = c.endpoint
        return [.blob(try encoder.encode(c.app)), .optionalText(e.host), .text(e.ip), .int(Int(e.port)), .text(e.transport.rawValue),
                try optionalBlob(e.geo), .optionalBool(e.onLocalSubnet), .optionalBool(e.onLink), .optionalBool(e.onBroadcast),
                e.localPort.map { .int(Int($0)) } ?? .null, .text(c.direction.rawValue), .blob(try encoder.encode(c.interface)),
                .text(c.state.rawValue), .int(Int64(bitPattern: c.bytesSent)), .int(Int64(bitPattern: c.bytesReceived)),
                .date(c.firstSeen), c.establishedAt.map(SavedValue.date) ?? .null, .bool(c.isLive), c.pid.map { .int(Int($0)) } ?? .null,
                .blob(try encoder.encode(KeptVerdict(verdict: c.verdict, refusals: c.refusals))), try optionalBlob(c.identifiedProtocol), try optionalBlob(c.route)]
    }

    private func optionalBlob<T: Encodable>(_ value: T?) throws -> SavedValue {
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

    mutating func connection(_ r: SavedRow) -> Connection? {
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

    private static func decoded<T: Decodable>(_ r: SavedRow, _ column: Int32, _ cache: inout [Data: T], _ decoder: JSONDecoder) -> T? {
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
        try db.read(.allowedServers, .written { $0.exactText(appID); $0.exactText(path); $0.number(Int64(limit)) }) { $0.text() }.filter { !$0.isEmpty }
    }
}
