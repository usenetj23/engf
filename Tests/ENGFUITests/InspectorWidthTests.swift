import AppKit
import ENGFCore
import SwiftUI
import Testing
@testable import ENGFUI

@MainActor @Suite("Inspector width") struct InspectorWidthTests {
    private func width(_ view: some View, _ model: AppModel) -> CGFloat {
        NSHostingController(rootView: view.environment(model)).sizeThatFits(in: CGSize(width: InspectorWidth().min, height: 900)).width
    }

    @Test func findingsFitTheNarrowestColumn() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        for kind in SecurityAlertKind.allCases {
            let alert = SecurityAlert(kind: kind, severity: .critical, message: "A long message about what was found, with a name in it that has no place to break",
                                      entity: "a-long-name-that-goes-on-and-on.cdn.hosting.example", appNames: ["com.example.Service.With.A.Long.Name"], occurredAt: Date())
            model.securityAlerts = [alert]
            #expect(width(AlertInspector(alert: alert), model) <= InspectorWidth().min, "\(kind)")
            #expect(width(IncidentInspector(incident: try #require(model.incidents.first)), model) <= InspectorWidth().min, "\(kind)")
        }
    }
}
