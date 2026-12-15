import Foundation

extension Store {
    public func save(tlsPosture rows: [TlsPostureLedger.Row], now: Date) throws {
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

    public func tlsPostureRows(now: Date) throws -> [TlsPostureLedger.Row] {
        let first = TlsPostureLedger.day(now) - TlsPostureLedger.retentionDays + 1
        return try db.query("SELECT app_id, day, hellos, legacy, tls13, post_quantum, ech FROM tls_posture WHERE day >= ?", [.int(first)]) { r in
            TlsPostureLedger.Row(appID: r.text(0), day: Int(r.int(1)),
                                 counts: .init(hellos: Int(r.int(2)), legacy: Int(r.int(3)), tls13: Int(r.int(4)),
                                               postQuantum: Int(r.int(5)), ech: Int(r.int(6))))
        }
    }

    public func deleteTlsPosture() throws { _ = try db.run("DELETE FROM tls_posture", []) }
}
