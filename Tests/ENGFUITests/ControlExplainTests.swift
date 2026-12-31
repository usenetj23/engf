import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("engfctl explain in the app") struct ControlExplainTests {
    private let chat = AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app", signing: CodeSigning(kind: .adHoc))

    private func model(allowChanges: Bool = true) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.groups = [RuleGroup(name: "Work")]
        m.isLoaded = true
        m.setMode(.silentDeny)
        if allowChanges { m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false } }
        return m
    }

    private func open(_ m: AppModel, _ host: String, action: RuleAction = .deny, reason: String = "No rule matched: Silent Deny blocks it", rule: UUID? = nil) {
        let source: Verdict.Source = rule.map { .rule($0) } ?? .modeDefault(.silentDeny)
        let connection = Connection(app: chat, endpoint: Endpoint(host: host, ip: "192.0.2.7", port: 443, transport: .tcp),
                                    verdict: Verdict(action: action, source: source, reason: reason))
        m.handle(.opened(connection))
        if !m.connections.contains(where: { $0.app.id == chat.id }) { m.connections = ConnectionList(Array(m.connections) + [connection]) }
    }

    private func run(_ m: AppModel, _ line: String) async -> ControlResponse {
        guard let request = ControlRequest(arguments: line.split(separator: " ").map(String.init)) else {
            return ControlResponse(ok: false, output: "usage", exit: ControlExit.usage)
        }
        return await m.handleControl(request)
    }

    private func object(_ response: ControlResponse) throws -> [String: Any] {
        try #require(try JSONSerialization.jsonObject(with: Data(response.output.utf8)) as? [String: Any])
    }

    @Test func explainsTheLastBlockedConnectionAndAnEntryById() async throws {
        let m = try model()
        open(m, "old.example")
        open(m, "fine.example", action: .allow, reason: "Allow all → fine.example")
        open(m, "ads.example")
        let denied = try object(await run(m, "explain --last-denied --json"))
        #expect(denied["host"] as? String == "ads.example" && denied["decision"] as? String == "deny" && denied["source"] as? String == "mode")
        #expect(denied["origin"] as? String == "recorded" && (denied["suggested_fix"] as? [String])?.isEmpty == false)
        let last = try object(await run(m, "explain --last --json"))
        #expect(last["host"] as? String == "ads.example", "the newest entry, blocked or not")
        let id = try #require(denied["log_entry_id"] as? Int)
        #expect(try object(await run(m, "explain \(id) --json"))["host"] as? String == "ads.example")
        #expect(try object(await run(m, "explain --last-denied --app com.example.chat --json"))["app"] as? String == "Chat")
        #expect(await run(m, "explain --last-denied --app Nothing").exit == ControlExit.notFound)
        #expect(await run(m, "explain 99999").exit == ControlExit.notFound)
        #expect(await run(m, "explain --last").output.contains("decision\t"), "plain text without --json")
    }

    @Test func aWhatIfGoesThroughTheRulesInForce() async throws {
        let m = try model()
        open(m, "seed.example")
        let before = try object(await run(m, "explain --host ads.example --app Chat --json"))
        #expect(before["origin"] as? String == "computed" && before["decision"] as? String == "deny" && before["source"] as? String == "mode")
        #expect(before["log_entry_id"] is NSNull)
        let added = await run(m, "rules add --json")
        #expect(!added.ok, "adding needs a file")
        m.addRule(Rule(name: "Chat to ads", action: .allow, condition: RuleCondition(app: .app(chat.ref()), server: .host("ads.example")),
                       groupID: m.groups[0].id))
        let after = try object(await run(m, "explain --host ads.example --app com.example.chat --port 443 --proto tcp --json"))
        #expect(after["decision"] as? String == "allow" && after["source"] as? String == "rule")
        #expect((after["rule"] as? [String: Any])?["name"] as? String == "Chat to ads")
        #expect(await run(m, "explain --host ads.example --app Unknown").exit == ControlExit.notFound)
        #expect(await run(m, "explain --host ads.example").exit == ControlExit.usage)
        #expect(await run(m, "explain --host ads.example --app Chat --proto gopher").exit == ControlExit.usage)
        #expect(await run(m, "explain").exit == ControlExit.usage)
    }

    @Test func aDeletedRuleIsReportedAsChangedSince() async throws {
        let m = try model()
        open(m, "ads.example", reason: "Deny all → ads.example", rule: UUID())
        let result = try object(await run(m, "explain --last-denied --json"))
        #expect(result["configuration_changed"] as? Bool == true && (result["changed_since"] as? String)?.contains("no longer exists") == true)
        #expect((result["rule"] as? [String: Any])?["exists"] as? Bool == false)
    }

    @Test func isHistoryAndSoNeedsTheSwitchButNotAnUnlockedSettingsScreen() async throws {
        let m = try model(allowChanges: false)
        open(m, "ads.example")
        for line in ["explain --last", "explain --last-denied --json", "explain --host a.example --app Chat"] {
            let r = await run(m, line)
            #expect(!r.ok && r.exit == ControlExit.refused, "\(line): \(r.output)")
        }
        m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false; $0.settingsEditingProtected = true }
        m.lockSettings()
        let rulesBefore = m.rules, settingsBefore = m.settings
        #expect(await run(m, "explain --last-denied --json").ok, "read only, so it works while the settings are locked")
        #expect(await run(m, "explain --host a.example --app Chat").ok)
        #expect(m.rules == rulesBefore && m.settings == settingsBefore, "it changes nothing")
        m.updateSettings { $0.lockHidesContent = true }
        for line in ["explain --last", "explain --last-denied --json", "explain --host a.example --app Chat --json", "explain 1"] {
            let r = await run(m, line)
            #expect(!r.ok && r.exit == ControlExit.refused && r.output.contains("locked"), "\(line): \(r.output)")
        }
    }
}
