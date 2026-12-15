import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Log events") struct LogEventTests {
    private func file() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("events-\(UUID().uuidString).jsonl") }

    @Test func splitsAuditRecordsIntoFindingsAndChanges() throws {
        let url = file()
        defer { try? FileManager.default.removeItem(at: url) }
        let log = AuditLog(url: url)
        let rule = UUID()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        log.append("finding", "warning protocolMismatch|ssh.github.com", at: start)
        log.append("rule added", "\(rule.uuidString) {}", at: start.addingTimeInterval(1))
        log.append("profile applied", "Work", at: start.addingTimeInterval(2))
        log.flush()
        let records = log.entries(limit: 10)

        let findings = records.compactMap { LogEvent(finding: $0) }
        #expect(findings.count == 1)
        #expect(findings.first?.subject == "ssh.github.com")
        #expect(findings.first?.detail == SecurityAlertKind.protocolMismatch.title)
        #expect(findings.first.map { $0.kind.map(LogEvent.inspectionKinds.contains) ?? false } == true)

        let changes = records.compactMap { LogEvent(configuration: $0, ruleText: { $0 == rule ? "Block everything" : nil }) }
        #expect(changes.map(\.title) == ["Profile applied", "Rule added"])
        #expect(changes.map(\.subject) == ["Work", "Block everything"])
        #expect(LogEvent.newestFirst(findings + changes).map(\.source) == [.configuration, .configuration, .finding])
        #expect(changes[0].matches("work") && !changes[0].matches("nothing"))
    }

    @Test func inspectorFactsForFindingsAndRuleChanges() {
        let rule = UUID()
        let time = Date(timeIntervalSince1970: 1_800_000_000)
        let finding = LogEvent(finding: AuditLog.Record(sequence: 1, time: time, event: "finding", detail: "warning protocolMismatch|ssh.github.com"))
        #expect(finding?.facts.map(\.title) == ["Severity", "Kind", "Subject"])
        #expect(finding?.facts.last?.value == "ssh.github.com")

        let record = AuditLog.Record(sequence: 2, time: time, event: "rule changed", detail: "\(rule.uuidString) {\"b\":1,\"a\":[true]}")
        let change = LogEvent(configuration: record, ruleText: { _ in "Block X" })
        #expect(change?.ruleID == rule)
        #expect(change?.recorded == "{\"b\":1,\"a\":[true]}")
        #expect(change?.fullDetail.contains("\n  \"a\"") == true)
        #expect(change?.facts.first(where: { $0.title == "Rule" })?.value == "Block X")

        let plain = LogEvent(configuration: AuditLog.Record(sequence: 3, time: time, event: "profile applied", detail: "Work"), ruleText: { _ in nil })
        #expect(plain?.ruleID == nil && plain?.fullDetail == "Work")
    }

    @Test func prettyJSONRefusesPlainText() {
        #expect(LogEvent.prettyJSON("Work") == nil)
        #expect(LogEvent.prettyJSON("{\"a\":1}") == "{\n  \"a\" : 1\n}")
    }
}
