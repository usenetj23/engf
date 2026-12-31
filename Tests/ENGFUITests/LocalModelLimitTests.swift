import AppKit
import Foundation
import SwiftUI
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Local models: report and switch") struct LocalModelLimitTests {
    private static let ollama = AppIdentity(name: "ollama", path: "/opt/example/bin/ollama", signing: .adHoc)
    private static let python = "/opt/example/bin/python3.13"

    private static func script(_ path: String?) -> AppIdentity {
        var app = AppIdentity(name: "python3.13", path: python, signing: .adHoc)
        app.script = path.map { ScriptRef(path: $0, sha256: nil) }
        return app
    }

    private static func model() -> AppModel {
        let m = AppModel(store: AppModel.memoryStore(), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.handle(.opened(T.flow(ollama, host: "registry.example", ip: "198.51.100.1", sent: 4_096, recv: 9_000_000)))
        m.handle(.opened(T.flow(ollama, host: "nas.example", ip: "192.168.1.9", cc: "LAN", sent: 700, recv: 900)))
        m.handle(.opened(T.flow(ollama, host: "telemetry.example", ip: "198.51.100.7", action: .deny, count: 6)))
        m.handle(.opened(T.flow(script("/opt/example/venv/bin/mlx_lm.server"), host: "models.example", ip: "198.51.100.2", sent: 50, recv: 60)))
        m.handle(.opened(T.flow(T.browser, host: "www.site.example", ip: "203.0.113.3", sent: 1, recv: 1)))
        m.refreshConnections()
        return m
    }

    private func row(_ m: AppModel, _ name: String = "Ollama") async throws -> LocalModelReport.Row {
        try #require(await m.localModelReport(.h24).rows.first { $0.model.name == name })
    }

    private func isOn(_ m: AppModel, _ row: LocalModelReport.Row) -> Bool {
        m.localModelSwitch(of: row).decision.state == .on
    }

    @Test func reportsWhatWasSeen() async throws {
        let m = Self.model()
        let report = await m.localModelReport(.h24)
        #expect(report.rows.map(\.model.name) == ["MLX LM", "Ollama"])
        #expect(report.parts == 24 && report.recorded <= 24 && report.periodText.contains("24"))
        let ollama = report.rows[1], script = report.rows[0]
        #expect(ollama.total?.sent == 4_096 && ollama.total?.localSent == 700 && ollama.total?.blocked == 6 && ollama.servers.count == 3)
        #expect(script.sentText == LocalModelReport.Row.notTold && script.blockedText == LocalModelReport.Row.notTold)
        #expect(await AppModel.preview.localModelReport(.d7).rows.isEmpty)
    }

    @Test func theSwitchMakesOneRuleAndTakesItAway() async throws {
        let m = Self.model(), found = try await row(m), before = m.rules
        #expect(m.localModelSwitch(of: found).decision.state == .off && !m.localModelSwitch(of: found).stillAllowed.isEmpty)
        m.setLocalModelLimited(true, found)
        m.setLocalModelLimited(true, found)
        let rule = try #require(m.rules.first { $0.mark == .limitedModel })
        #expect(m.rules.count == before.count + 1 && m.localModelSwitch(of: found).isOn && m.localModelSwitch(of: found).rule?.id == rule.id)
        #expect(rule.action == .deny && rule.condition.direction == .outgoing && rule.condition.server == .any && rule.lifetime == .forever)
        #expect(m.localModelSwitch(of: found).stillAllowed.isEmpty)
        m.clearHistory()
        #expect(isOn(m, try await row(m)))
        m.setLocalModelLimited(false, found)
        #expect(m.rules == before && m.localModelSwitch(of: found).decision.state == .off)
    }

    @Test func aRuleOfThePersonsOwnIsNeverRemoved() async throws {
        let m = Self.model(), found = try await row(m)
        let group = try #require(m.defaultGroup)
        var own = try #require(LocalModelLimit.rule(for: found.model, groupID: group.id))
        own.notes = "mine"
        m.addRule(own)
        #expect(m.localModelSwitch(of: found).decision.state == .ownRule && m.localModelSwitch(of: found).rule?.id == own.id)
        let before = m.rules
        m.setLocalModelLimited(true, found)
        m.setLocalModelLimited(false, found)
        #expect(m.rules == before)
        own.isPriority = false
        m.updateRule(own)
        #expect(m.localModelSwitch(of: found).decision.state == .off)
        own.isPriority = true
        own.condition.server = .domain("example.com")
        m.updateRule(own)
        #expect(m.localModelSwitch(of: found).decision.state == .off)
    }

    @Test func aRuleChangedAfterwardsIsLeftAlone() async throws {
        let m = Self.model(), found = try await row(m)
        m.setLocalModelLimited(true, found)
        var rule = try #require(m.rules.first { $0.mark == .limitedModel })
        rule.isEnabled = false
        m.updateRule(rule)
        #expect(m.localModelSwitch(of: found).decision.state == .off)
        m.setLocalModelLimited(true, found)
        #expect(m.localModelSwitch(of: found).isOn && m.localModelSwitch(of: found).rule?.id == rule.id)

        rule.isEnabled = true
        rule.condition.port = .single(443)
        m.updateRule(rule)
        #expect(m.localModelSwitch(of: found).decision.state == .off)
        m.setLocalModelLimited(true, found)
        #expect(m.rules.count { $0.mark == .limitedModel } == 2)
        m.setLocalModelLimited(false, found)
        #expect(m.rules.filter { $0.mark == .limitedModel }.map(\.id) == [rule.id] && m.rule(id: rule.id)?.condition.port == .single(443))
    }

    @Test func aLockKeepsTheRule() async throws {
        let m = Self.model(), found = try await row(m)
        m.setLocalModelLimited(true, found)
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.setLocalModelLimited(false, found)
        #expect(isOn(m, found))
    }

    @Test func saysWhereAnotherRuleStillLetsItGo() async throws {
        let m = Self.model(), found = try await row(m)
        m.setLocalModelLimited(true, found)
        var allow = Rule(action: .allow, condition: RuleCondition(app: .app(Self.ollama.ref()), server: .host("registry.example")), groupID: try #require(m.defaultGroup).id)
        m.addRule(allow)
        #expect(m.localModelSwitch(of: found).stillAllowed.isEmpty, "a rule for one server does not get past the limit")
        allow.isPriority = true
        m.updateRule(allow)
        #expect(m.localModelSwitch(of: found).stillAllowed == ["ollama: registry.example"])
    }

    @Test func aScriptGetsARuleForItselfAlone() async throws {
        let m = Self.model(), found = try await row(m, "MLX LM")
        m.setLocalModelLimited(true, found)
        #expect(isOn(m, found) && m.localModelSwitch(of: found).stillAllowed.isEmpty)
        func action(_ app: AppIdentity) -> RuleAction? { m.evaluateIgnoringPause(ConnectionRequest(app: app, host: nil, ip: "198.51.100.9", port: 443))?.action }
        #expect(action(Self.script("/opt/example/venv/bin/mlx_lm.server")) == .deny && action(Self.script("/opt/example/other.py")) != .deny)
    }

    @Test func theCommandGivesTheSameNumbers() async throws {
        let m = Self.model()
        m.updateSettings { $0.commandLineMayChange = true }
        let request = try #require(ControlRequest(arguments: ["ai", "models", "--range", "h24", "--json"]))
        let rows = try #require(try JSONSerialization.jsonObject(with: Data(await m.handleControl(request).output.utf8)) as? [[String: Any]])
        #expect(rows.map { $0["model"] as? String } == ["MLX LM", "Ollama"])
        #expect(rows[1]["sent"] as? Int == 4_096 && rows[1]["blocked"] as? Int == 6 && rows[1]["outgoing-blocked"] as? Bool == false)
        #expect(rows[0]["told-apart"] as? Bool == false && !(rows[0]["sent"] is Int))
    }

    private static func snapshotModel() async -> AppModel {
        let m = model()
        m.status = .active
        let known = await m.localModelReport(.d7).rows
        if let ollama = known.first(where: { $0.model.name == "Ollama" }) {
            m.setLocalModelLimited(true, ollama)
            m.modelLinks[ollama.id, default: .init()].note(clients: [.init(app: T.browser, lastSeen: Date())], servers: [.init(app: T.slack, lastSeen: Date())])
        }
        await m.refreshLocalModels(.d7)
        return m
    }

    @Test func render() async throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let m = await Self.snapshotModel()
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            func draw(_ view: some View, _ size: CGSize, _ file: String) throws {
                try SnapshotTests.render(view.environment(m), size: size, appearance: scheme, to: out.appendingPathComponent("local-models-\(file)-\(name).png"))
            }
            for (file, title) in [("ollama", "Ollama"), ("script", "MLX LM")] {
                let report = try #require(m.localModels), row = try #require(report.rows.first { $0.model.name == title })
                try draw(LocalServicesScreen(pane: .models, modelID: row.id), CGSize(width: 1280, height: 420), file)
                try draw(LocalModelDetail(row: row, report: report), CGSize(width: 360, height: 1440), "detail-\(file)")
            }
            try SnapshotTests.render(LocalServicesScreen(pane: .models).environment(AppModel.preview), size: CGSize(width: 1048, height: 420), appearance: scheme,
                                     to: out.appendingPathComponent("local-models-empty-\(name).png"))
        }
    }

    @Test func recordedHistory() async throws {
        guard let db = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DB"] else { return }
        let m = AppModel(store: try Store(location: .file(URL(fileURLWithPath: db))), evaluator: CachedRuleEvaluator())
        await m.load()
        await m.refreshLocalServices()
        for range in [TrafficRange.h24, .d7, .m12] {
            let started = ContinuousClock.now
            let report = await m.localModelReport(range)
            print("MODELS \(range.rawValue) \(report.recorded)/\(report.parts) in \(ContinuousClock.now - started), \(m.connections.count) connections")
            for row in report.rows {
                print("MODELS", row.model.name, row.model.place, row.model.offer, row.ports, row.clients.map { "\($0.app.name): \($0.total?.sent ?? 0)" }, row.total as Any)
                for server in row.servers.prefix(40) {
                    print("  ", server.sample.app.name, server.sample.endpoint.displayHost, server.role, server.isLocal, server.connections, server.sent, server.received, server.blocked)
                }
            }
        }
    }
}
