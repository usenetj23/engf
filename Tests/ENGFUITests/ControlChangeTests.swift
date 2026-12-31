import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("engfctl changes") @MainActor struct ControlChangeTests {
    private func model() throws -> (AppModel, RuleGroup) {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        let group = RuleGroup(name: "Work")
        model.groups = [group]
        return (model, group)
    }

    @Test func nothingThatWeakensOrRevealsUntilAllowed() async throws {
        let (model, group) = try model()
        for request in [ControlRequest(command: .groupOff, target: "Work"), ControlRequest(command: .log), ControlRequest(command: .backup)] {
            let response = await model.handleControl(request)
            #expect(response.ok == false && response.exit == ControlExit.refused, "exit 77, as docs/ENGFCTL.md says")
        }
        #expect(model.group(id: group.id)?.isEnabled == true)
        #expect(await model.handleControl(ControlRequest(command: .groupsList)).output == "on \tWork\t\(model.groups[0].id.uuidString)")
    }

    @Test func allowedChangesRespectTheSettingsLock() async throws {
        let (model, group) = try model()
        model.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false }
        #expect(await model.handleControl(ControlRequest(command: .groupOff, target: "Work")).ok)
        #expect(model.group(id: group.id)?.isEnabled == false)
        #expect(await model.handleControl(ControlRequest(command: .groupOn, target: "Nope")).ok == false)
        model.updateSettings { $0.settingsEditingProtected = true }
        model.lockSettings()
        let locked = await model.handleControl(ControlRequest(command: .groupOn, target: "Work"))
        #expect(locked.ok == false && locked.exit == ControlExit.refused)
    }

    @Test func theNewCommandsParse() {
        #expect(ControlRequest(arguments: ["profile", "use", "Home"]) == ControlRequest(command: .profileUse, target: "Home"))
        #expect(ControlRequest(arguments: ["group", "off", "Work"]) == ControlRequest(command: .groupOff, target: "Work"))
        #expect(ControlRequest(arguments: ["log", "20"]) == ControlRequest(command: .log, count: 20))
        #expect(ControlRequest(arguments: ["log", "0"]) == nil)
        #expect(ControlRequest(arguments: ["log", "999999999"]) == nil)
        #expect(ControlRequest(arguments: ["backup"]) == ControlRequest(command: .backup))
    }
}
