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
        #expect(ControlRequest(arguments: ["capture", "app", "Safari"])?.ttl == 60)
        #expect(ControlRequest(arguments: ["capture", "address", "192.0.2.1", "5"])?.command == .captureAddress)
        #expect(ControlRequest(arguments: ["capture", "address", "192.0.2.1", "0"]) == nil)
        #expect(ControlRequest(arguments: ["settings", "set", "mode", "deny"])?.value == "deny")
        #expect(ControlRequest(arguments: ["restore", "b.json"])?.target?.hasPrefix("/") == true)
    }

    @Test func setsOnlyTheListedSettingsAndOnlyWhenAllowed() async throws {
        let model = try model()
        let deny = ControlRequest(command: .settingsSet, target: "mode", value: "deny")
        #expect(await model.handleControl(deny).ok == false)
        model.updateSettings { $0.commandLineMayChange = true }
        #expect(await model.handleControl(deny).ok)
        #expect(model.mode == .silentDeny)
        let guardKey = ControlRequest(command: .settingsSet, target: "commandLineMayChange", value: "off")
        #expect(await model.handleControl(guardKey).ok == false)
        #expect(await model.handleControl(ControlRequest(command: .settingsList)).output.contains("mode\tdeny"))
    }

    @Test func restoreAsksThePersonAndRefusesOtherFiles() async throws {
        let model = try model()
        model.bootstrapDefaults()
        model.updateSettings { $0.commandLineMayChange = true }
        var asked = 0
        model.confirmControlRestore = { _, _ in asked += 1; return false }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("{}".utf8).write(to: file)
        #expect(await model.handleControl(ControlRequest(command: .restore, target: file.path)).ok == false)
        try await model.backupData().write(to: file)
        #expect(await model.handleControl(ControlRequest(command: .restore, target: file.path)).ok)
        while model.isConfirmingRestore { await Task.yield() }
        #expect(asked == 1 && !model.persistenceClosed)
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
