import Foundation
import Testing
@testable import ENGFCore

private func alerts() -> [SecurityAlert] {
    [SecurityAlert(kind: .beacon, severity: .critical, message: "Beaconing, every 60 s \"regular\"", entity: "c2.evil.example",
                   appNames: ["=cmd()"], occurredAt: Fx.t0),
     SecurityAlert(kind: .threatHit, severity: .warning, message: "Listed | address=bad", entity: "203.0.113.5", appNames: ["curl"], occurredAt: Fx.t0),
     SecurityAlert(kind: .dualUse, severity: .info, message: "Tool seen\nsecond line", entity: "nc", appNames: [], occurredAt: Fx.t0)]
}

private func text(_ format: AlertExportFormat) -> String {
    String(decoding: AlertExport.data(alerts(), as: format, now: Fx.t0), as: UTF8.self)
}

@Suite("Alert export") struct AlertExportTests {
    @Test func csvQuotesAndDefusesFormulas() {
        let csv = text(.csv)
        #expect(csv.hasPrefix("time,severity,kind,entity,apps,message\r\n"))
        #expect(csv.contains("\"Beaconing, every 60 s \"\"regular\"\"\""))
        #expect(csv.contains("'=cmd()"))
    }

    @Test func csvAddsTheReviewStateLastWhenGiven() {
        let csv = String(decoding: AlertExport.data(alerts(), as: .csv, now: Fx.t0, state: { _ in "Resolved" }), as: UTF8.self)
        let lines = csv.split(separator: "\r\n")
        #expect(lines.first == "time,severity,kind,entity,apps,message,state")
        #expect(lines.dropFirst().allSatisfy { $0.hasSuffix(",Resolved") })
    }

    @Test func jsonRoundTrips() throws {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        #expect(try decoder.decode([SecurityAlert].self, from: AlertExport.data(alerts(), as: .json, now: Fx.t0)) == alerts())
    }

    @Test func stixHasIndicatorsOnlyForHosts() throws {
        let bundle = try #require(JSONSerialization.jsonObject(with: AlertExport.data(alerts(), as: .stix, now: Fx.t0)) as? [String: Any])
        #expect(bundle["type"] as? String == "bundle")
        let objects = try #require(bundle["objects"] as? [[String: Any]])
        #expect(objects.compactMap { $0["pattern"] as? String }.sorted()
                == ["[domain-name:value = 'c2.evil.example']", "[ipv4-addr:value = '203.0.113.5']"])
        for object in objects where object["type"] as? String == "indicator" {
            for key in ["id", "type", "spec_version", "created", "modified", "valid_from", "pattern_type"] { #expect(object[key] != nil) }
        }
        let first = AlertExport.data(alerts(), as: .stix, now: Fx.t0)
        let second = AlertExport.data(alerts(), as: .stix, now: Fx.t0)
        #expect(first == second)
    }

    @Test func ecsIsOneObjectPerLine() throws {
        let lines = text(.ecs).split(separator: "\n")
        #expect(lines.count == 3)
        let first = try #require(JSONSerialization.jsonObject(with: Data(lines[0].utf8)) as? [String: Any])
        #expect((first["event"] as? [String: Any])?["dataset"] as? String == "engf.alert")
    }

    @Test func yaraLRulesCoverHostsOnly() {
        let rules = text(.yaraL)
        #expect(rules.contains("rule engf_beacon_c2_evil_example"))
        #expect(rules.contains("$e.target.ip = \"203.0.113.5\""))
        #expect(!rules.contains("dualUse"))
    }
}

@Suite("Syslog") struct SyslogTests {
    @Test func rfc3164HasPriorityTimestampAndOneLine() {
        let line = SyslogFormat.rfc3164.message(alerts()[2], host: "my mac")
        #expect(line.hasPrefix("<134>"))
        #expect(line.contains(" my-mac eNGF: "))
        #expect(!line.contains("\n"))
        #expect(line.contains("engf_id=\"dualUse|nc\""))
    }

    @Test func cefEscapesItsSeparators() {
        let line = SyslogFormat.cef.message(alerts()[1], host: "mac")
        #expect(line.hasPrefix("CEF:0|eNGF|eNGF|1|threatHit|"))
        #expect(line.contains("|6|"))
        #expect(line.contains("msg=Listed | address\\=bad"))
    }

    @Test func parsesTheServerSetting() {
        #expect(SyslogTarget("siem.example")?.port == 514)
        #expect(SyslogTarget("10.0.0.2:1514")?.port == 1514)
        #expect(SyslogTarget("") == nil)
        #expect(SyslogTarget("bad host") == nil)
        #expect(SyslogTarget("host:0") == nil)
    }
}

@Suite("Audit log") struct AuditLogTests {
    private func file() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl") }

    @Test func chainsEntriesAndSurvivesReopening() throws {
        let url = file()
        defer { try? FileManager.default.removeItem(at: url) }
        let first = AuditLog(url: url)
        first.append("rule added", "a", at: Fx.t0)
        first.flush()
        let log = AuditLog(url: url)
        log.append("lockdown on", "", at: Fx.t0)
        #expect(log.verify() == .intact(entries: 2))
        let mode = try FileManager.default.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int
        #expect(mode == 0o600)
    }

    @Test func readsEveryEntryBackwardsAcrossChunks() throws {
        let url = file()
        defer { try? FileManager.default.removeItem(at: url) }
        let log = AuditLog(url: url)
        let detail = String(repeating: "x", count: 150)
        for i in 0..<3000 { log.append("rule added", "\(i) \(detail)", at: Fx.t0.addingTimeInterval(Double(i))) }
        log.flush()
        let all = log.entries(limit: 10_000)
        #expect(all.count == 3000)
        #expect(all.map(\.sequence) == Array((1...3000).reversed()))
        #expect(all.allSatisfy { $0.detail.hasSuffix(detail) })
        let recent = log.entries(since: Fx.t0.addingTimeInterval(2990), limit: 100)
        #expect(recent.map(\.sequence) == Array((2991...3000).reversed()))
        #expect(log.entries(limit: 5).map(\.sequence) == [3000, 2999, 2998, 2997, 2996])
    }

    @Test func reportsTheFirstTamperedEntry() throws {
        let url = file()
        defer { try? FileManager.default.removeItem(at: url) }
        let log = AuditLog(url: url)
        for detail in ["one", "two", "three"] { log.append("event", detail, at: Fx.t0) }
        log.flush()
        let edited = try String(contentsOf: url, encoding: .utf8).replacingOccurrences(of: "\"two\"", with: "\"TWO\"")
        try edited.write(to: url, atomically: true, encoding: .utf8)
        #expect(AuditLog(url: url).verify() == .broken(atEntry: 2))
        let removed = edited.split(separator: "\n").dropFirst().joined(separator: "\n") + "\n"
        try removed.write(to: url, atomically: true, encoding: .utf8)
        #expect(AuditLog(url: url).verify() == .broken(atEntry: 1))
    }

    @Test func readsEntriesNewestFirstWithinTheRangeAndLimit() throws {
        let url = file()
        defer { try? FileManager.default.removeItem(at: url) }
        let log = AuditLog(url: url)
        for (offset, detail) in ["one", "two", "three", "four"].enumerated() {
            log.append("event", detail, at: Fx.t0.addingTimeInterval(Double(offset) * 100))
        }
        log.flush()
        let all = log.entries(limit: 10)
        #expect(all.map(\.detail) == ["four", "three", "two", "one"])
        #expect(all.map(\.sequence) == [4, 3, 2, 1])
        #expect(log.entries(limit: 2).map(\.detail) == ["four", "three"])
        let middle = log.entries(since: Fx.t0.addingTimeInterval(50), until: Fx.t0.addingTimeInterval(250), limit: 10)
        #expect(middle.map(\.detail) == ["three", "two"])
        #expect(log.entries(limit: 0).isEmpty)
        #expect(AuditLog(url: file()).entries(limit: 5).isEmpty)
    }

    @Test func parsesFindingDetails() {
        let parsed = AuditLog.Finding.parse("warning protocolMismatch|ssh.github.com")
        #expect(parsed == AuditLog.Finding(severity: .warning, kind: .protocolMismatch, subject: "ssh.github.com"))
        #expect(AuditLog.Finding.parse("critical idsMatch|1.2.3.4|x")?.subject == "1.2.3.4|x")
        #expect(AuditLog.Finding.parse("info newHost")?.subject == "")
        #expect(AuditLog.Finding.parse("loud newHost|a") == nil)
        #expect(AuditLog.Finding.parse("info nothing|a") == nil)
        #expect(AuditLog.Finding.parse("garbage") == nil)
    }
}
