@testable import ENGFCore
@testable import ENGFUI
import Foundation
import Testing

@MainActor @Suite("engfctl without an answer of the library") struct ControlFaultTests {
    private func run(_ m: AppModel, _ line: String) async throws -> ControlResponse { try await ControlApprovalModelTests().run(m, line) }

    private func silent<T: Sendable>(_ question: ControlLibrary, _ body: @MainActor () async throws -> T) async rethrows -> T {
        try await ControlLibrary.$stands.withValue({ $0 == question ? [] : nil }, operation: body)
    }

    @Test func noAnswerIsNotNothingToAsk() async throws {
        let (m, person) = try ControlApprovalModelTests().model()
        m.updateSettings { $0.dnsProtectionEnabled = true; $0.notificationsEnabled = true; $0.showAlerts = true }
        m.put(hostGroups: [HostGroup(name: "Servers", entries: ["a.example"])])
        let settings = m.settings
        for (question, line) in [(ControlLibrary.value, "settings set dns-protection off"), (.value, "settings set notifications off"), (.value, "settings set show-alerts off"),
                                 (.seconds, "pause 5m"), (.list, "hostgroup set Servers --entries b.example"), (.gate, "settings set dns-protection off"), (.check, "mode set allow"),
                                 (.find, "rules delete x")] {
            let reply = try await silent(question) { try await run(m, line) }
            #expect(!reply.ok && person.asked.isEmpty, "\(line): \(reply.output)")
        }
        #expect(m.settings == settings && m.pause == nil && m.hostGroups[0].entries == ["a.example"] && m.mode == .alert)
        person.answer = .refused
        #expect(try await !silent(.loosens) { try await run(m, "settings set dns-protection off") }.ok)
        #expect(person.asked.count == 1 && m.settings == settings)
    }

    @Test func theFirstTwoSettingsAreAskedAboutAndJudgedAsTheOthers() async throws {
        let (m, person) = try ControlApprovalModelTests().model()
        m.updateSettings { $0.dnsProtectionEnabled = true }
        #expect(try await run(m, "settings set dns-protection off").output == m.controlSettings)
        #expect(person.asked.count == 1 && !m.settings.dnsProtectionEnabled)
        #expect(try await run(m, "settings set dns-protection on").ok && person.asked.count == 1 && m.settings.dnsProtectionEnabled)
        #expect(try await run(m, "settings set dns-protection maybe").output == "dns-protection takes on or off.")
        #expect(try await run(m, "settings set nothing on").exit == ControlExit.notFound && person.asked.count == 1)
    }

    @Test func aRestoreIsNotMadeOnceEngfctlMayNotChangeAnything() async throws {
        let (m, _) = try ControlApprovalModelTests().model()
        let backup = try SettingsBackup.decode(await m.backupData())
        let changes = try m.controlRestoreLines(backup)
        m.confirmControlRestore = { [m] _, _, _, _ in
            m.settings.commandLineMayChange = false
            return .approved
        }
        #expect(await !m.confirmsControlRestore(backup, changing: changes, on: try m.freshTicket()))
        m.settings.commandLineMayChange = true
        m.confirmControlRestore = { _, _, _, _ in .approved }
        #expect(await m.confirmsControlRestore(backup, changing: changes, on: try m.freshTicket()))
    }

    @Test func aHiddenCharacterLeavesASign() async throws {
        let (m, person) = try ControlApprovalModelTests().model()
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        m.auditLog = AuditLog(url: url)
        let name = "Al\u{202E}lows\u{200B}", shown = "Al\u{FFFD}lows\u{FFFD}"
        #expect(AppModel.controlQuoted(name).contains(shown))
        let at = try #require(m.groups.firstIndex { $0.name == "Allows" })
        m.groups[at].name = name
        _ = try #require(m.addRule(Rule(name: name, action: .allow, condition: RuleCondition(server: .host("a.example")), groupID: m.groups[at].id)))
        for on in [false, true] {
            #expect(await m.handleControl(ControlRequest(command: on ? .groupOn : .groupOff, target: name)).ok)
        }
        #expect(person.asked.count == 2 && person.asked.allSatisfy { $0.details.contains { $0.contains(shown) } })
        m.auditControl("restore", "/tmp/\(name)")
        m.auditControlAnswer(.refused, to: "restore /tmp/\(name)")
        let kept = try #require(m.auditLog?.entries(limit: 20)).map(\.detail)
        #expect(kept.filter { $0.contains(shown) }.count == 6 && !kept.contains { $0.contains("\u{202E}") }, "\(kept)")
        let alert = ControlQuestionAlert.make(person.asked[0], caller: ["/tmp/\(name)"], own: nil)
        #expect(alert.informativeText.contains(shown))
    }
}
