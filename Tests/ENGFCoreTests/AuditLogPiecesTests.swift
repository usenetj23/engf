import Foundation
import Testing
@testable import ENGFCore

@Suite("Audit log in pieces") struct AuditLogPiecesTests {
    @Test func aLogLargerThanOneReadPieceVerifiesAndKeepsItsChain() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID()).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        let detail = String(repeating: "x", count: 400)
        let first = AuditLog(url: url)
        for i in 0..<1_500 { first.append("event", "\(i) \(detail)") }
        #expect(first.verify() == .intact(entries: 1_500))
        let second = AuditLog(url: url)
        second.append("event", "last")
        #expect(second.verify() == .intact(entries: 1_501))
        #expect(second.entries(limit: 1).first?.detail == "last")
        #expect(((try? FileManager.default.attributesOfItem(atPath: url.path)[.size] as? Int) ?? 0) > 256 * 1024)
    }
}
