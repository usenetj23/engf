import ENGFCore
import Foundation

extension AppModel {
    func ruleRows(suggestions: [UUID: RuleSuggestionKind]) -> [RuleRow] {
        let groupsInOrder = groups.sorted { lhs, rhs in
            lhs.sortOrder == rhs.sortOrder ? lhs.name < rhs.name : lhs.sortOrder < rhs.sortOrder
        }
        let grouped = groupsInOrder.flatMap { rules(in: $0) }
        let listed = Set(grouped.map(\.id))
        let ordered = grouped + rules.filter { !listed.contains($0.id) }
        var groupByID: [UUID: RuleGroup] = [:]
        for group in groups where groupByID[group.id] == nil { groupByID[group.id] = group }
        let members: TrafficListMembers = if case .smart(let list) = effectiveRulesScope, list.needsFilter { trafficLists } else { TrafficListMembers() }
        return ordered.map { r in
            let g = groupByID[r.groupID]
            return RuleRow(rule: r, groupName: g?.name ?? "No group", groupColor: g?.color ?? .gray, groupIsEnabled: (g?.isEnabled ?? false) && isHere(g?.machineID) && isHere(r.machineID),
                           appName: r.isNamedForAnyApp ? r.name : RuleText.appName(r.condition.app, appGroups: appGroups),
                           serverText: serverText(r.condition.server) + RuleSentence.countrySuffix(r.condition.geo), portText: portText(r.condition),
                           lifetimeText: lifetimeText(of: r), suggestion: suggestions[r.id],
                           isSuspended: ruleSeparators.holder(for: r)?.isActive == false,
                           isActive: members.active.contains(r.id), isRecentlySeen: members.used.contains(r.id))
        }
    }

    var suggestionKinds: [UUID: RuleSuggestionKind] {
        var kinds: [UUID: RuleSuggestionKind] = [:]
        for suggestion in ruleSuggestions where kinds[suggestion.ruleID] == nil { kinds[suggestion.ruleID] = suggestion.kind }
        return kinds
    }

    func ruleTrafficSummary() -> [UUID: RuleTraffic] {
        var out = Dictionary(uniqueKeysWithValues: connectionTotals.byRule().map {
            ($0.rule, RuleTraffic(sent: $0.bytesSent, received: $0.bytesReceived, connections: $0.connections, flows: $0.flows, lastSeen: $0.lastSeen))
        })
        for (id, rate) in ruleRates { out[id]?.rateUp = rate.up; out[id]?.rateDown = rate.down }
        return out
    }

    func blocklistRuleRows() -> [RuleRow] {
        blocklists.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }.map { list in
            let rule = Rule(id: list.id, name: list.name,
                            notes: "Subscribed blocklist with \(Formatting.count(list.entryCount)) entries, managed on the Blocklists screen.",
                            action: .deny, condition: RuleCondition(direction: list.hasAddressEntries ? .both : .outgoing), isEnabled: list.isEnabled,
                            createdAt: list.updatedAt, lastMatchedAt: list.blockedToday > 0 ? list.updatedAt : nil,
                            matchCount: list.blockedToday, groupID: Self.blocklistsRowGroupID)
            return RuleRow(rule: rule, groupName: "Blocklists", groupColor: .red, groupIsEnabled: true,
                           appName: list.name, serverText: "\(Formatting.count(list.entryCount)) entries",
                           portText: "Any", lifetimeText: "Forever", suggestion: nil, blocklist: list,
                           isSuspended: ruleSeparators.holder(of: list.id)?.isActive == false)
        }
    }

    static let blocklistsRowGroupID = UUID(uuidString: "00000000-0000-0000-0000-e6b10c6b1157")!
}
