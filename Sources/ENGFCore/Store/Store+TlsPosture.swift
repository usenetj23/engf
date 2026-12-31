import Foundation

extension Store {
    private static func firstDay(_ now: Date) -> Int64 { Int64(TlsPostureLedger.day(now) - TlsPostureLedger.retentionDays + 1) }

    public func save(tlsPosture rows: [TlsPostureLedger.Row], now: Date) throws {
        try db.write(.postures, .written {
            $0.number(Self.firstDay(now))
            $0.list(rows) { wire, row in
                wire.exactText(row.appID)
                for number in [row.day, row.counts.hellos, row.counts.legacy, row.counts.tls13, row.counts.postQuantum, row.counts.ech] { wire.number(Int64(number)) }
            }
        })
    }

    public func tlsPostureRows(now: Date) throws -> [TlsPostureLedger.Row] {
        try db.read(.postures, .written { $0.number(Self.firstDay(now)) }) { reader in
            guard let app = reader.text(), let day = reader.whole(), let hellos = reader.whole(), let legacy = reader.whole(), let tls13 = reader.whole(),
                  let postQuantum = reader.whole(), let ech = reader.whole() else { return nil }
            return .init(appID: app, day: day, counts: .init(hellos: hellos, legacy: legacy, tls13: tls13, postQuantum: postQuantum, ech: ech))
        }
    }

    public func deleteTlsPosture() throws { try db.write(.deletePostures) }
}
