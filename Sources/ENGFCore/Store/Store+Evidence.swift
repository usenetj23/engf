import Foundation

extension Store {
    public func save(evidence sealed: Data, id: String, findingID: String, at: Date, now: Date, retentionDays: Int) throws {
        try db.run("INSERT OR REPLACE INTO evidence (id, finding_id, at, size, sealed) VALUES (?, ?, ?, ?, ?)",
                   [.text(id), .text(findingID), .date(at), .int(sealed.count), .blob(sealed)])
        try pruneEvidence(now: now, retentionDays: retentionDays)
    }

    public func sealedEvidence(findingID: String) throws -> [Data] {
        try db.query("SELECT sealed FROM evidence WHERE finding_id = ? ORDER BY at DESC", [.text(findingID)]) { $0.data(0) }
    }

    public func evidenceFindingIDs() throws -> Set<String> {
        Set(try db.query("SELECT DISTINCT finding_id FROM evidence", []) { $0.text(0) })
    }

    public func evidenceEntries() throws -> [EvidencePolicy.Entry] {
        try db.query("SELECT id, at, size FROM evidence", []) {
            EvidencePolicy.Entry(id: $0.text(0), at: $0.date(1), size: Int($0.int(2)))
        }
    }

    public func pruneEvidence(now: Date, retentionDays: Int, maximumBytes: Int = EvidencePolicy.maximumTotalBytes) throws {
        let doomed = EvidencePolicy.expired(try evidenceEntries(), now: now, days: retentionDays, maximumBytes: maximumBytes)
        guard !doomed.isEmpty else { return }
        try db.transaction { for id in doomed { try db.run("DELETE FROM evidence WHERE id = ?", [.text(id)]) } }
    }

    public func deleteAllEvidence() throws {
        _ = try db.run("DELETE FROM evidence", [])
    }
}
