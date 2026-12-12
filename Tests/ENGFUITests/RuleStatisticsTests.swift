import Foundation
import Observation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor struct RuleStatisticsTests {
    private final class Flag: @unchecked Sendable { var isSet = false }

    private func changes(_ read: () -> Void, during act: () -> Void) -> Bool {
        let flag = Flag()
        withObservationTracking(read) { flag.isSet = true }
        act()
        return flag.isSet
    }

    @Test func countingAMatchAnnouncesStatisticsOnly() {
        let m = AppModel.preview
        let group = RuleGroup(name: "Mine")
        m.groups = [group]
        let rule = Rule(action: .deny, condition: RuleCondition(), groupID: group.id)
        m.rules = [rule]
        func count() { m.countMatch(of: rule.id, at: Date()); m.applyMatchCounts() }
        #expect(!changes({ _ = m.rules; _ = m.blocklists }, during: count))
        #expect(changes({ _ = m.statisticsRevision }, during: count))
        #expect(m.activity(of: rule).matches == 2)
        #expect(changes({ _ = m.rules }) { m.toggleRule(rule.id) })
    }

    @Test func aMatchRedrawsOnlyTheCellsOfItsRule() {
        let m = AppModel.preview
        let group = RuleGroup(name: "Mine")
        m.groups = [group]
        let hit = Rule(action: .deny, condition: RuleCondition(port: .single(1)), groupID: group.id)
        let other = Rule(action: .deny, condition: RuleCondition(port: .single(2)), groupID: group.id)
        m.rules = [hit, other]
        let shown = (m.activity(of: hit), m.activity(of: other))
        func count() { m.countMatch(of: hit.id, at: Date()); m.applyMatchCounts() }
        #expect(!changes({ _ = shown.1.matches; _ = shown.1.lastMatched; _ = shown.1.traffic }, during: count))
        #expect(changes({ _ = shown.0.matches }, during: count))
        m.clearHistory()
        #expect(shown.0.matches == 0 && shown.0.lastMatched == nil)
    }

    @Test func trafficListsChangeOnlyWithTheirMembers() {
        let m = AppModel.preview
        let id = UUID(), now = Date()
        m.ruleTraffic = [id: RuleTraffic(flows: 1, lastSeen: now)]
        m.updateTrafficLists(now: now)
        #expect(m.trafficLists.active == [id] && m.trafficLists.used == [id])
        m.ruleTraffic = [id: RuleTraffic(sent: 500, flows: 2, lastSeen: now.addingTimeInterval(1), rateUp: 500)]
        #expect(!changes({ _ = m.trafficLists }) { m.updateTrafficLists(now: now.addingTimeInterval(5)) })
        m.ruleTraffic = [:]
        #expect(changes({ _ = m.trafficLists }) { m.updateTrafficLists(now: now.addingTimeInterval(10)) })
    }
}
