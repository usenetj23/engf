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
        let date = try #require(Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 30, hour: 4, minute: 44, second: 44)))
        let widest = InspectorWidth().min + 0.5
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        for kind in SecurityAlertKind.allCases {
            let alert = SecurityAlert(kind: kind, severity: .critical, message: "A long message about what was found, with a name in it that has no place to break",
                                      entity: "a-long-name-that-goes-on-and-on.cdn.hosting.example", appNames: ["com.example.Service.With.A.Long.Name"], occurredAt: date)
            model.securityAlerts = [alert]
            #expect(width(AlertInspector(alert: alert), model) <= widest, "\(kind)")
            #expect(width(IncidentInspector(incident: try #require(model.incidents.first)), model) <= widest, "\(kind)")
        }
    }

    @Test(arguments: ["en", "de", "es", "fr", "it", "pl", "zh-Hans"])
    func theNetworkMonitorsPanelsFitInEachLanguage(language: String) throws {
        let widest = InspectorWidth().min + 0.5, vm = MonitorViewModel()
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        let app = T.slack
        let connection = Connection(app: app, endpoint: Endpoint(host: "service.example.com", ip: "203.0.113.7", port: 443, transport: .tcp), bytesSent: 1_234_567_890,
                                    bytesReceived: 9_876_543_210, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: ""))
        let group = MonitorRow(.init(id: "group", kind: .group, grouping: .apps, title: app.name, subtitle: nil, app: app, countryCode: nil,
                                     verdict: .allowed, location: "", port: 0, portText: "", sent: 1_234_567_890, received: 9_876_543_210,
                                     lastSeen: Date(timeIntervalSinceNow: -2_700), isLive: false, isIncoming: false, childCount: 17))
        Localization.$taskLanguage.withValue(language) {
            #expect(width(MonitorGroupDetail(vm: vm, group: group), model) <= widest)
            #expect(width(MonitorConnectionDetail(vm: vm, connection: connection), model) <= widest)
        }
    }
}
