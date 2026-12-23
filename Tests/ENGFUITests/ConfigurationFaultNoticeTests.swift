import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Configuration fault notices") struct ConfigurationFaultNoticeTests {
    @Test func anUnsavedUpdateIsNotedOncePerUpdateAndReason() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.auditLog = AuditLog(url: url)
        for _ in 0..<3 { m.noteConfigurationFault(ConfigurationFault(kind: .notSaved, reason: "disk full", digest: "a")) }
        m.noteConfigurationFault(ConfigurationFault(kind: .notSaved, reason: "disk full", digest: "b"))
        m.noteConfigurationFault(ConfigurationFault(kind: .rejected, reason: "bad", digest: "c"))
        m.noteConfigurationFault(ConfigurationFault(kind: .rejected, reason: "bad", digest: "c"))
        m.auditLog?.flush()
        let log = try String(contentsOf: url, encoding: .utf8)
        #expect(log.components(separatedBy: "filter could not save rules").count - 1 == 2)
        #expect(log.components(separatedBy: "filter rejected rules").count - 1 == 2)
    }
}
