import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Command line actions") @MainActor struct ControlActionTests {
    private func model() throws -> AppModel {
        AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
    }

    @Test func parsesTheNewCommandsAndRefusesBadOnes() throws {
        #expect(ControlRequest(arguments: ["log", "stream"])?.after == LogStream.start)
        #expect(ControlRequest(arguments: ["capture", "app", "Safari"]).map { $0.command == .captureApplication && $0.ttl == nil } == true)
        #expect(ControlRequest(arguments: ["capture", "address", "192.0.2.1", "5"])?.command == .captureAddress)
        #expect(ControlRequest(arguments: ["capture", "address", "192.0.2.1", "0"]) == nil)
        #expect(ControlRequest(arguments: ["settings", "set", "mode", "deny"])?.value == "deny")
        #expect(ControlRequest(arguments: ["restore", "b.json"])?.target?.hasPrefix("/") == true)
    }

    @Test func setsOnlyTheListedSettingsAndOnlyWhenAllowed() async throws {
        let model = try model()
        let deny = ControlRequest(command: .settingsSet, target: "mode", value: "deny")
        #expect(await model.handleControl(deny).ok == false)
        model.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false }
        #expect(await model.handleControl(deny).ok)
        #expect(model.mode == .silentDeny)
        let guardKey = ControlRequest(command: .settingsSet, target: "commandLineMayChange", value: "off")
        #expect(await model.handleControl(guardKey).ok == false)
        #expect(await model.handleControl(ControlRequest(command: .settingsList)).output.contains("mode\tdeny"))
    }

    @Test func restoreAsksThePersonAndRefusesOtherFiles() async throws {
        let model = try model()
        model.bootstrapDefaults()
        model.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false }
        var asked = 0
        model.confirmControlRestore = { _, _, _, _ in asked += 1; return .refused }
        model.isScreenAvailable = { true }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).json")
        let log = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).jsonl")
        defer { for url in [file, log] { try? FileManager.default.removeItem(at: url) } }
        model.auditLog = AuditLog(url: log)
        try Data("{}".utf8).write(to: file)
        #expect(await model.handleControl(ControlRequest(command: .restore, target: file.path)).ok == false)
        try await model.backupData().write(to: file)
        #expect(await model.handleControl(ControlRequest(command: .restore, target: file.path)).ok)
        while model.controlQuestionObstacle(from: nil)?.message.contains("already asking") == true { await Task.yield() }
        #expect(asked == 1 && !model.persistenceClosed)
        let kept = try #require(model.auditLog?.entries(limit: 10).filter { $0.event == "command line question" })
        #expect(kept.map(\.detail) == ["refused: restore \(file.path)"], "a refused restore leaves a trace")
        let again = await model.handleControl(ControlRequest(command: .restore, target: file.path))
        #expect(again.exit == ControlExit.tryLater && asked == 1, "a program cannot repeat the question at once")
    }

    @Test func profileAndGroupNamesStayHiddenWhileContentIsHidden() async throws {
        let model = try model()
        model.bootstrapDefaults()
        #expect(await model.handleControl(ControlRequest(command: .groupsList)).ok)
        model.updateSettings { $0.settingsEditingProtected = true; $0.lockHidesContent = true }
        model.lockSettings()
        for command in [ControlRequest.Command.profilesList, .groupsList] {
            let answer = await model.handleControl(ControlRequest(command: command))
            #expect(!answer.ok && answer.exit == ControlExit.refused, "\(command)")
        }
    }
}
