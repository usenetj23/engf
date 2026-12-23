import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Forwarding and audit") struct ForwardingModelTests {
    private final class Sent: @unchecked Sendable { var messages: [String] = [] }

    private func finding(_ entity: String) -> SecurityAlert {
        SecurityAlert(kind: .beacon, severity: .warning, message: "m", entity: entity, appNames: [], occurredAt: Date())
    }

    @Test func forwardsEachFindingOnceAndOnlyWithAServer() throws {
        let m = AppModel(store: try Store(location: .memory))
        let sent = Sent()
        m.sendSyslog = { _, messages in sent.messages += messages }
        m.recordFindings([finding("a.example")], now: Date())
        #expect(sent.messages.isEmpty)

        m.updateSettings(by: .user) { $0.syslogTarget = "siem.example:1514" }
        m.recordFindings([finding("b.example")], now: Date())
        m.recordFindings([finding("b.example")], now: Date())
        #expect(sent.messages.count == 1)
    }

    @Test func aFindingIsNotForwardedAgainAfterARelaunch() async throws {
        let store = try Store(location: .memory), sent = Sent()
        let first = AppModel(store: store)
        await first.start()
        first.sendSyslog = { _, messages in sent.messages += messages }
        first.updateSettings(by: .user) { $0.syslogTarget = "siem.example:1514" }
        first.recordFindings([finding("a.example")], now: Date())
        #expect(sent.messages.count == 1)
        await first.flushPersistence(); await first.stop()

        let second = AppModel(store: store)
        await second.start()
        second.sendSyslog = { _, messages in sent.messages += messages }
        second.recordFindings([finding("a.example"), finding("b.example")], now: Date())
        #expect(sent.messages.count == 2, "only the new one")
    }

    @Test(arguments: [true, false]) func aFindingTheServerHadNotTakenIsSentAfterARelaunch(wasTaken: Bool) async throws {
        let store = try Store(location: .memory), sent = Sent()
        func launch() async -> AppModel {
            let m = AppModel(store: store)
            m.sendSyslog = { _, messages in sent.messages += messages }
            await m.start()
            return m
        }
        let first = await launch()
        first.settings.syslogTransport = .tcp
        first.settings.syslogTarget = "127.0.0.1:9"
        first.persist(.setting(StoreKey.appSettings, String(decoding: try JSONEncoder().encode(first.settings), as: UTF8.self)))
        first.recordFindings([finding("a.example")], now: Date())
        var status = SyslogStatus()
        status.state = .connected
        status.queued = wasTaken ? 0 : 1
        first.syslogChanged(status)
        await first.flushPersistence(); await first.stop()
        #expect(sent.messages.count == 1)

        let second = await launch()
        second.recordFindings([finding("a.example")], now: Date())
        second.recordFindings([finding("a.example")], now: Date())
        #expect(sent.messages.count == (wasTaken ? 1 : 2))
        second.updateSettings(by: .user) { $0.syslogTarget = "" }
        await second.stop()
    }

    @Test func aRecordFromTheFutureDoesNotSilenceAFinding() throws {
        let m = AppModel(store: try Store(location: .memory)), sent = Sent()
        m.sendSyslog = { _, messages in sent.messages += messages }
        m.updateSettings(by: .user) { $0.syslogTarget = "siem.example:1514" }
        m.recordFindings([finding("a.example")], now: Date().addingTimeInterval(7_200))
        m.recordFindings([finding("a.example")], now: Date())
        #expect(sent.messages.count == 2)
    }

    @Test func auditsRuleChangesAndLockdownButNotTheStartingRules() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        let m = AppModel(store: try Store(location: .memory))
        m.groups = [RuleGroup(name: "My Rules")]
        m.auditLog = AuditLog(url: url)
        m.isLoaded = true
        m.auditRules()
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("x.example")), groupID: m.groups[0].id))
        m.setLockdown(true)
        m.deleteRule(m.rules[0].id)
        m.auditLog?.flush()
        let log = try String(contentsOf: url, encoding: .utf8)
        #expect(log.components(separatedBy: "rule added").count == 2)
        #expect(log.contains("lockdown on"))
        #expect(log.contains("rule removed"))
        #expect(m.auditLog?.verify() == .intact(entries: 3))
    }
}

@MainActor @Suite("Audit forwarding") struct AuditForwardingModelTests {
    private final class Sent: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: [String] = []
        func add(_ messages: [String]) { lock.withLock { stored += messages } }
        var messages: [String] { lock.withLock { stored } }
    }

    @Test func sendsAuditEntriesOnlyWhenOnAndAServerIsSet() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url); try? FileManager.default.removeItem(at: url.appendingPathExtension("forwarded")) }
        let m = AppModel(store: try Store(location: .memory))
        let sent = Sent()
        m.sendSyslog = { _, messages in sent.add(messages) }
        m.auditLog = AuditLog(url: url)
        m.auditLog?.append("lockdown", "on")
        m.updateSettings(by: .user) { $0.syslogAuditRecords = true }
        m.auditLog?.flush()
        #expect(sent.messages.isEmpty)

        m.updateSettings(by: .user) { $0.syslogTarget = "siem.example:1514" }
        m.auditLog?.append("lockdown", "off")
        m.auditLog?.flush()
        let lockdowns = { sent.messages.filter { $0.contains("event=\"lockdown\"") } }
        #expect(sent.messages.first?.contains("engf_audit=1 ") == true)
        #expect(lockdowns().count == 2)
        #expect(lockdowns().last?.hasSuffix("detail=off") == true)

        m.updateSettings(by: .user) { $0.syslogAuditRecords = false }
        m.auditLog?.append("lockdown", "on")
        m.auditLog?.flush()
        #expect(lockdowns().count == 2)
    }
}
