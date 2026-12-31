import Foundation
@testable import ENGFCore

extension Store {
    func putAsSwift(trafficRows rows: [TrafficLedger.Row]) throws {
        let db = try rawDatabase
        try db.transaction { try writeTraffic(rows, db) }
    }

    private func writeTraffic(_ rows: [TrafficLedger.Row], _ db: SQLiteDatabase) throws {
        for r in rows {
            try db.run("INSERT INTO traffic_buckets (resolution, bucket_start, app_id, bytes_in, bytes_out, connections, denied) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(resolution, bucket_start, app_id) DO UPDATE SET bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, connections = excluded.connections, denied = excluded.denied",
                       [.int(r.resolution.rawValue), .int(r.bucketStart), .text(r.appID), .int(Int64(clamping: r.cell.bytesIn)),
                        .int(Int64(clamping: r.cell.bytesOut)), .int(r.cell.connections), .int(r.cell.denied)])
        }
    }

    func putAsSwift(flowRows rows: [FlowTraffic.Row]) throws {
        let db = try rawDatabase
        try db.transaction {
            for r in rows {
                try db.run("INSERT INTO flow_traffic (resolution, bucket_start, flow, bytes_in, bytes_out, opened) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(resolution, bucket_start, flow) DO UPDATE SET bytes_in = excluded.bytes_in, bytes_out = excluded.bytes_out, opened = excluded.opened",
                           [.int(r.resolution.rawValue), .int(r.start), .int(Int64(bitPattern: r.flow)),
                            .int(Int64(clamping: r.received)), .int(Int64(clamping: r.sent)), .int(Int64(r.opened))])
            }
        }
    }

    func flowRowsAsSwift() throws -> [FlowTraffic.Row] {
        try rawDatabase.query("SELECT resolution, bucket_start, flow, bytes_in, bytes_out, opened FROM flow_traffic", []) { r in
            TrafficResolution(rawValue: Int(r.int(0))).map {
                FlowTraffic.Row(resolution: $0, start: Int(r.int(1)), flow: UInt64(bitPattern: r.int(2)),
                                received: UInt64(clamping: r.int(3)), sent: UInt64(clamping: r.int(4)), opened: UInt32(clamping: r.int(5)))
            }
        }.compactMap { $0 }
    }

    func pruneFlowRowsAsSwift(before cutoffs: [TrafficResolution: Int]) throws {
        let db = try rawDatabase
        try db.transaction {
            for (res, start) in cutoffs {
                try db.run("DELETE FROM flow_traffic WHERE resolution = ? AND bucket_start < ?", [.int(res.rawValue), .int(start)])
            }
        }
    }

    func clearHistoryAsSwift() throws {
        let db = try rawDatabase
        try db.transaction {
            try db.run("DELETE FROM connections")
            try db.run("DELETE FROM traffic_buckets")
            try db.run("DELETE FROM flow_traffic")
            try db.run("DELETE FROM connection_log")
            try db.run("DELETE FROM tls_posture")
        }
    }

    func deleteHistoryAsSwift(of connections: [Connection]) throws {
        let db = try rawDatabase
        guard !connections.isEmpty else { return }
        let ids = String(decoding: try JSONEncoder().encode(connections.map(\.id)), as: UTF8.self)
        let flows = "[" + connections.map { FlowTraffic.key($0.id) }.flatMap { [$0, FlowTraffic.refusedKey($0)] }
            .map { String(Int64(bitPattern: $0)) }.joined(separator: ",") + "]"
        try db.transaction {
            try db.run("DELETE FROM connections WHERE id IN (SELECT value FROM json_each(?))", [.text(ids)])
            try db.run("DELETE FROM flow_traffic WHERE flow IN (SELECT value FROM json_each(?))", [.text(flows)])
            for c in connections {
                try db.run("DELETE FROM connection_log WHERE app_id = ?1 AND host = ?2 AND protocol = ?3 AND direction = ?4 AND (CASE WHEN ?4 = 'incoming' AND local_port > 0 THEN local_port ELSE port END) = ?5",
                                      [.text(c.app.id), .text(c.endpoint.displayHost), .text(c.endpoint.transport.rawValue),
                                       .text(c.direction.rawValue), .int(Int(c.servicePort))])
            }
        }
    }

    func pruneHistoryAsSwift(now: Date, connectionRetentionDays: Int, ledgerCutoffs: [TrafficResolution: Int],
                             rolledUp rows: [TrafficLedger.Row] = []) throws {
        let cutoff = now.addingTimeInterval(-Double(max(1, connectionRetentionDays)) * 86_400)
        let db = try rawDatabase
        try db.transaction {
            try writeTraffic(rows, db)
            try db.run("DELETE FROM connections WHERE last_seen < ?", [.date(cutoff)])
            for (res, start) in ledgerCutoffs {
                try db.run("DELETE FROM traffic_buckets WHERE resolution = ? AND bucket_start < ?", [.int(res.rawValue), .int(start)])
            }
        }
        try pruneLogAsSwift(before: cutoff)
    }

    func putAsSwift(log entries: [LogEntry]) throws {
        let db = try rawDatabase
        try db.transaction {
            try db.reusing("INSERT INTO connection_log (at, app_id, app_name, action, host, ip, port, protocol, direction, interface, country, reason, pid, local_port, rule_id, bundle_id, path, signature, user_id, started_by, route_kind, route_target, route_rule_id, started_chain) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)") { insert in
                for e in entries {
                    try insert.run([.date(e.at), .text(e.appID), .text(e.appName), .text(e.action.rawValue), .text(e.host), .text(e.ip),
                                    .int(Int(e.port)), .text(e.transport.rawValue), .text(e.direction.rawValue), .text(e.interface),
                                    .text(e.country), .text(e.reason), .int(Int(e.pid)), .int(Int(e.localPort)),
                                    .text(e.ruleID?.uuidString ?? ""), .text(e.bundleID), .text(e.path), .text(e.signature),
                                    .int(e.userID.map { Int($0) } ?? -1), .text(e.startedBy),
                                    .optionalText(e.route?.kind.rawValue), .optionalText(e.route?.target),
                                    .optionalText(e.route?.ruleID?.uuidString), .text(LogEntry.chainText(e.startedFrom))])
                }
            }
        }
    }

    static func dropPrefixes(_ wanted: Bool) -> [SQLValue] {
        let prefixes = InspectionReport.dropReasonPrefixes
        precondition(prefixes.count == 4, "the log statement binds four drop reasons")
        return prefixes.map { .optionalText(wanted ? $0 : nil) }
    }

    func logEntriesAsSwift(_ query: LogQuery, since: Date, until: Date = .distantFuture, limit: Int = 1000, offset: Int = 0) throws -> [LogEntry] {
        let needle = query.text.trimmingCharacters(in: .whitespaces)
        let pattern = needle.isEmpty ? nil : "%" + needle.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "%", with: "\\%").replacingOccurrences(of: "_", with: "\\_") + "%"
        return try rawDatabase.query("SELECT seq, at, app_id, app_name, action, host, ip, port, protocol, direction, interface, country, reason, pid, local_port, rule_id, bundle_id, path, signature, user_id, started_by, route_kind, route_target, route_rule_id, started_chain FROM connection_log WHERE at >= ?1 AND (?2 IS NULL OR action = ?2) AND (?3 IS NULL OR app_name LIKE ?3 ESCAPE '\\' OR host LIKE ?3 ESCAPE '\\' OR ip LIKE ?3 ESCAPE '\\' OR CAST(port AS TEXT) LIKE ?3 ESCAPE '\\' OR started_chain LIKE ?3 ESCAPE '\\') AND (?6 IS NULL OR instr(?6, char(31) || app_name || char(31)) > 0) AND (?7 IS NULL OR instr(?7, char(31) || host || char(31)) > 0) AND (?8 IS NULL OR instr(?8, char(31) || ip || char(31)) > 0) AND (?9 IS NULL OR instr(?9, char(31) || CAST(port AS TEXT) || char(31)) > 0) AND (?10 IS NULL OR instr(?10, char(31) || protocol || char(31)) > 0) AND (?11 IS NULL OR instr(?11, char(31) || direction || char(31)) > 0) AND (?12 IS NULL OR instr(?12, char(31) || country || char(31)) > 0) AND (?13 IS NULL OR instr(?13, char(31) || interface || char(31)) > 0) AND (?14 IS NULL OR instr(?14, char(31) || reason || char(31)) > 0) AND at <= ?15 AND (?16 = 0 OR route_kind IS NOT NULL) AND (?17 IS NULL OR instr(reason, ?17) = 1 OR instr(reason, ?18) = 1 OR instr(reason, ?19) = 1 OR instr(reason, ?20) = 1) ORDER BY at DESC, seq DESC LIMIT ?4 OFFSET ?5",
                            [.date(since), .optionalText(query.action?.rawValue), .optionalText(pattern), .int(limit), .int(offset),
                             .optionalText(query.bound(.application)), .optionalText(query.bound(.host)), .optionalText(query.bound(.address)),
                             .optionalText(query.bound(.port)), .optionalText(query.bound(.transport)), .optionalText(query.bound(.direction)),
                             .optionalText(query.bound(.country)), .optionalText(query.bound(.interface)), .optionalText(query.bound(.reason)), .date(until),
                             .bool(query.routed)] + Self.dropPrefixes(query.droppedByInspection)) { row in
            LogEntry(id: row.int(0), at: row.date(1), appID: row.text(2), appName: row.text(3),
                     action: RuleAction(rawValue: row.text(4)) ?? .deny, host: row.text(5), ip: row.text(6),
                     port: UInt16(clamping: row.int(7)), transport: TransportProtocol(rawValue: row.text(8)) ?? .tcp,
                     direction: TrafficDirection(rawValue: row.text(9)) ?? .outgoing, interface: row.text(10),
                     country: row.text(11), reason: row.text(12), pid: Int32(clamping: row.int(13)),
                     localPort: UInt16(clamping: row.int(14)), ruleID: UUID(uuidString: row.text(15)), bundleID: row.text(16),
                     path: row.text(17), signature: row.text(18), userID: row.int(19) < 0 ? nil : UInt32(clamping: row.int(19)),
                     startedBy: row.text(20),
                     route: RouteOutcome(storedKind: row.optionalText(21), target: row.optionalText(22), ruleID: row.optionalText(23)),
                     startedFrom: LogEntry.chain(row.text(24)))
        }
    }

    func setRouteAsSwift(_ outcome: RouteOutcome, appID: String, host: String, transport: TransportProtocol,
                         direction: TrafficDirection, port: UInt16, since: Date = .distantPast, now: Date = Date()) throws {
        let earliest = max(since, now.addingTimeInterval(-120))
        _ = try rawDatabase.query("UPDATE connection_log SET route_kind = ?1, route_target = ?2, route_rule_id = ?3, action = CASE WHEN ?1 = 'blocked' THEN 'deny' ELSE action END WHERE seq = (SELECT MAX(seq) FROM connection_log WHERE app_id = ?4 AND host = ?5 AND protocol = ?6 AND direction = ?7 AND port = ?8 AND route_kind IS NULL AND at >= ?9) RETURNING seq",
                                   [.text(outcome.kind.rawValue), .text(outcome.target), .optionalText(outcome.ruleID?.uuidString),
                                    .text(appID), .text(host), .text(transport.rawValue), .text(direction.rawValue), .int(Int(port)),
                                    .date(earliest)]) { $0.int(0) }
    }

    func pruneLogAsSwift(before cutoff: Date, keeping: Int = LogEntry.maximumKept) throws {
        let db = try rawDatabase
        try db.transaction {
            try db.run("DELETE FROM connection_log WHERE at < ?", [.date(cutoff)])
            try db.run("DELETE FROM connection_log WHERE seq <= (SELECT MAX(seq) FROM connection_log) - ?", [.int(keeping)])
        }
    }

    func putAsSwift(tlsPosture rows: [TlsPostureLedger.Row], now: Date) throws {
        let db = try rawDatabase
        let first = TlsPostureLedger.day(now) - TlsPostureLedger.retentionDays + 1
        try db.transaction {
            for r in rows {
                try db.run("INSERT INTO tls_posture (app_id, day, hellos, legacy, tls13, post_quantum, ech) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(app_id, day) DO UPDATE SET hellos = excluded.hellos, legacy = excluded.legacy, tls13 = excluded.tls13, post_quantum = excluded.post_quantum, ech = excluded.ech",
                           [.text(r.appID), .int(r.day), .int(r.counts.hellos), .int(r.counts.legacy), .int(r.counts.tls13),
                            .int(r.counts.postQuantum), .int(r.counts.ech)])
            }
            try db.run("DELETE FROM tls_posture WHERE day < ?", [.int(first)])
        }
    }

    func tlsPostureRowsAsSwift(now: Date) throws -> [TlsPostureLedger.Row] {
        let first = TlsPostureLedger.day(now) - TlsPostureLedger.retentionDays + 1
        return try rawDatabase.query("SELECT app_id, day, hellos, legacy, tls13, post_quantum, ech FROM tls_posture WHERE day >= ?", [.int(first)]) { r in
            TlsPostureLedger.Row(appID: r.text(0), day: Int(r.int(1)),
                                 counts: .init(hellos: Int(r.int(2)), legacy: Int(r.int(3)), tls13: Int(r.int(4)),
                                               postQuantum: Int(r.int(5)), ech: Int(r.int(6))))
        }
    }

    func trafficRowsAsSwift() throws -> [TrafficLedger.Row] {
        try rawDatabase.query("SELECT resolution, bucket_start, app_id, bytes_in, bytes_out, connections, denied FROM traffic_buckets", []) { r in
            TrafficLedger.Row(resolution: TrafficResolution(rawValue: Int(r.int(0))) ?? .minute, bucketStart: Int(r.int(1)), appID: r.text(2),
                              cell: .init(bytesIn: UInt64(max(0, r.int(3))), bytesOut: UInt64(max(0, r.int(4))), connections: Int(r.int(5)), denied: Int(r.int(6))))
        }
    }
}
