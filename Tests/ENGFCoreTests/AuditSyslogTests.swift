import Foundation
import Testing
@testable import ENGFCore

@Suite("Audit log to syslog") struct AuditSyslogTests {
    private final class Batches: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: [[AuditLog.Record]] = []
        func add(_ batch: [AuditLog.Record]) { lock.withLock { stored.append(batch) } }
        var all: [[Int]] { lock.withLock { stored.map { $0.map(\.sequence) } } }
        var records: [AuditLog.Record] { lock.withLock { stored.flatMap { $0 } } }
    }

    private func records(_ sequences: ClosedRange<Int>) -> [AuditLog.Record] {
        sequences.reversed().map { AuditLog.Record(sequence: $0, time: Date(timeIntervalSince1970: 0), event: "e", detail: "") }
    }

    private func temporaryLog() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
    }

    @Test func backlogSendsWhatFollowsTheCursorOldestFirstAndBounded() {
        #expect(AuditLog.backlog(newestFirst: records(1...5), after: 2, limit: 10).map(\.sequence) == [3, 4, 5])
        #expect(AuditLog.backlog(newestFirst: records(1...50), after: 0, limit: 3).map(\.sequence) == [48, 49, 50])
        #expect(AuditLog.backlog(newestFirst: records(1...5), after: 5, limit: 10).isEmpty)
        #expect(AuditLog.backlog(newestFirst: [], after: 0, limit: 10).isEmpty)
        #expect(AuditLog.backlog(newestFirst: records(1...5), after: 0, limit: 0).isEmpty)
    }

    @Test func aLogCutBackBelowTheCursorSendsItsNewestEntry() {
        #expect(AuditLog.backlog(newestFirst: records(1...3), after: 9, limit: 10).map(\.sequence) == [3])
    }

    @Test func forwardsTheBacklogThenEachNewEntryAndResumesAfterARestart() throws {
        let url = temporaryLog()
        defer { try? FileManager.default.removeItem(at: url); try? FileManager.default.removeItem(at: url.appendingPathExtension("forwarded")) }
        let log = AuditLog(url: url)
        for index in 1...3 { log.append("event", "\(index)") }
        let sent = Batches()
        log.forward(backlog: 2) { sent.add($0) }
        log.append("event", "4")
        log.flush()
        #expect(sent.all == [[2, 3], [4]])
        let chain = sent.records
        #expect(chain[1].previous == chain[0].hash && chain[2].previous == chain[1].hash)
        #expect(chain.allSatisfy { $0.hash.count == 64 })

        log.forward(backlog: 0, to: nil)
        log.append("event", "5")
        log.append("event", "6")
        log.flush()
        #expect(sent.all.count == 2)

        let reopened = AuditLog(url: url)
        let resumed = Batches()
        reopened.forward(backlog: 100) { resumed.add($0) }
        reopened.flush()
        #expect(resumed.all == [[5, 6]])
        #expect(reopened.verify() == .intact(entries: 6))
    }

    @Test func rfc3164AuditMessageCarriesSequenceAndHashesOnOneLine() {
        let hash = String(repeating: "ab", count: 32), previous = String(repeating: "01", count: 32)
        let record = AuditLog.Record(sequence: 42, time: Date(timeIntervalSince1970: 1_700_000_000), event: "rule \"added\"",
                                     detail: "line\nbreak", previous: previous, hash: hash)
        let message = SyslogFormat.rfc3164.message(record, host: "mac.local")
        #expect(message.hasPrefix("<134>"))
        #expect(message.contains(" mac.local eNGF: engf_audit=42 time=1700000000 prev=\(previous) hash=\(hash) event=\"rule \\\"added\\\"\" detail=line break"))
        #expect(!message.contains("\n"))
    }

    @Test func cefAuditMessageCarriesSequenceAndHashesAsCustomFields() {
        let record = AuditLog.Record(sequence: 7, time: Date(timeIntervalSince1970: 2), event: "a|b", detail: "x=y",
                                     previous: String(repeating: "0", count: 64), hash: "zz12 cs9=evil")
        let message = SyslogFormat.cef.message(record, host: "h")
        #expect(message.hasPrefix("CEF:0|eNGF|eNGF|1|audit|a\\|b|3|"))
        #expect(message.contains("cn1Label=AuditSequence cn1=7 "))
        #expect(message.contains("cs1=\(String(repeating: "0", count: 64)) "))
        #expect(message.contains("cs2Label=Hash cs2=12c9e rt=2000 msg=x\\=y"))
    }

    @Test func aLongDetailIsCutButTheHashesStay() {
        let record = AuditLog.Record(sequence: 1, time: Date(), event: "e", detail: String(repeating: "d", count: 5_000),
                                     previous: String(repeating: "0", count: 64), hash: String(repeating: "f", count: 64))
        let message = SyslogFormat.rfc3164.message(record, host: "h")
        #expect(message.contains("hash=\(String(repeating: "f", count: 64))"))
        #expect(message.hasSuffix("detail=" + String(repeating: "d", count: 2048)))
    }
}
