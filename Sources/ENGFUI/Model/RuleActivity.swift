import Foundation
import Observation
import ENGFCore

@Observable final class RuleActivity {
    private(set) var matches: Int
    private(set) var lastMatched: Date?
    private(set) var traffic: RuleTraffic?

    init(matches: Int, lastMatched: Date?, traffic: RuleTraffic?) {
        self.matches = matches; self.lastMatched = lastMatched; self.traffic = traffic
    }

    func update(matches: Int, lastMatched: Date?) {
        if self.matches != matches { self.matches = matches }
        if self.lastMatched != lastMatched { self.lastMatched = lastMatched }
    }

    func update(traffic: RuleTraffic?) {
        if self.traffic != traffic { self.traffic = traffic }
    }
}

nonisolated struct TrafficListMembers: Equatable {
    var active: Set<UUID> = []
    var used: Set<UUID> = []
}

extension AppModel {
    func updateTrafficLists(now: Date = Date()) {
        let cutoff = now.addingTimeInterval(-RuleSmartList.usedWindow)
        var members = TrafficListMembers()
        for (id, traffic) in ruleTraffic {
            if traffic.isActive { members.active.insert(id) }
            if traffic.lastSeen >= cutoff { members.used.insert(id) }
        }
        for rule in rules where (rule.lastMatchedAt ?? .distantPast) >= cutoff { members.used.insert(rule.id) }
        if trafficLists != members { trafficLists = members }
    }

    func activity(of rule: Rule) -> RuleActivity {
        if let known = ruleActivities[rule.id] { return known }
        let now = self.rule(id: rule.id)
        let made = RuleActivity(matches: now?.matchCount ?? blocklists.first { $0.id == rule.id }?.blockedToday ?? rule.matchCount,
                                lastMatched: now?.lastMatchedAt ?? rule.lastMatchedAt, traffic: ruleTraffic[rule.id])
        ruleActivities[rule.id] = made
        return made
    }

    func publishCounts() {
        guard !ruleActivities.isEmpty else { return }
        for rule in rules {
            ruleActivities[rule.id]?.update(matches: rule.matchCount, lastMatched: rule.lastMatchedAt)
        }
        for list in blocklists {
            guard let shown = ruleActivities[list.id] else { continue }
            shown.update(matches: list.blockedToday, lastMatched: shown.lastMatched)
        }
    }

    func publishTraffic() {
        for (id, shown) in ruleActivities { shown.update(traffic: ruleTraffic[id]) }
    }
}
