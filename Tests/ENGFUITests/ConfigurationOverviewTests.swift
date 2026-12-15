import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Configuration overview") struct ConfigurationOverviewTests {
    @Test func everyAreaHasRowsWithHelpAndDestination() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        let areas = model.overviewAreas()
        #expect(areas.map(\.title).contains("Detection and Prevention"))
        let rows = areas.flatMap(\.rows)
        #expect(Set(rows.map(\.id)).count == rows.count)
        for id in ["ids", "ips", "mitre", "limits", "routing"] { #expect(rows.contains { $0.id == id }) }
        #expect(rows.allSatisfy { !$0.short.isEmpty && !$0.more.isEmpty })
        #expect(rows.first { $0.id == "ids" }?.state == "Off")
    }

    @Test func stateFollowsSettings() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        let sid = PacketRuleCatalog.all[0].sid
        model.updateSettings { $0.intrusionPrevention = true; $0.inspectionDropRules = [sid]; $0.inspectionCatalogRules = [sid] }
        let ips = try #require(model.overviewAreas().flatMap(\.rows).first { $0.id == "ips" })
        #expect(ips.state == "On, drop rules: 1")
    }
}
