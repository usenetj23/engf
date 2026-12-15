import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Sidebar panes") struct SidebarPaneTests {
    @Test func profilesAndObjectsAreConfiguration() {
        let configuration = Route.allCases.filter { SidebarPane.holding($0) == .configuration }

        #expect(Set(configuration) == [.configOverview, .profiles, .detections, .applications, .hostGroups, .portGroups, .schedules, .hosts, .networkTools])
        #expect(SidebarPane.holding(.rules) == .basic && SidebarPane.holding(.networkMonitor) == .basic)
    }

    @Test func eachSideOpensItsFirstScreenThenTheOneLeftThere() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())

        model.show(pane: .configuration)
        #expect(model.route == .configOverview)
        model.route = .schedules
        model.show(pane: .basic)
        #expect(model.route == .networkMonitor)
        model.route = .map
        model.show(pane: .configuration)
        #expect(model.route == .schedules)
        model.show(pane: .basic)
        #expect(model.route == .map)
    }

    @Test func choosingTheSideAlreadyShownChangesNothing() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.route = .rules
        model.show(pane: .basic)
        #expect(model.route == .rules)
    }
}
