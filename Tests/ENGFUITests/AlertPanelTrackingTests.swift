import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Alert panel tracking") struct AlertPanelTrackingTests {
    @Test("Each model change runs one pass, however many changes came before")
    func observationsDoNotAccumulate() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        model.updateSettings { $0.showAlerts = false }
        let controller = AlertPanelController(model: model)
        controller.start()

        for _ in 0 ..< 8 {
            model.alertPanelRequest += 1
            await settle()
        }
        let before = controller.passes
        model.ruleEditorRequest = RuleEditorRequest(rule: Rule(action: .deny, condition: RuleCondition(app: .any), groupID: UUID()), isNew: true)
        await settle()

        #expect(controller.passes == before + 1)
        controller.stop()
    }

    private func settle() async {
        for _ in 0 ..< 50 { await Task.yield() }
    }
}
