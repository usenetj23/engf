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
        let objects = objectsByServer()
        return ordered.map { r in
            let named = objects[r.condition.server]
            let g = groupByID[r.groupID]
            return RuleRow(rule: r, groupName: g?.title ?? tr("No group"), groupColor: g?.color ?? .gray, groupIsEnabled: (g?.isEnabled ?? false) && isHere(g?.machineID) && isHere(r.machineID),
                           appName: r.isNamedForAnyApp ? r.name : RuleText.appName(r.condition.app, appGroups: appGroups),
                           serverText: RuleSentence.server(named?.name ?? serverText(r.condition.server), in: r.condition.geo), portText: portText(r.condition),
                           serverAddress: serverAddress(of: r.condition.server, named: named),
                           lifetimeText: lifetimeText(of: r), suggestion: suggestions[r.id],
                           isSuspended: ruleSeparators.holder(for: r)?.isActive == false,
                           isActive: members.active.contains(r.id), isRecentlySeen: members.used.contains(r.id))
        }
    }

    private func serverAddress(of server: ServerMatcher, named: HostGroup?) -> String? {
        if named != nil { return Self.objectEntry(for: server) }
        guard case .group(let id) = server, let object = hostGroups.first(where: { $0.id == id }), object.entries.count == 1 else { return nil }
        return object.entries.first
    }

    var suggestionKinds: [UUID: RuleSuggestionKind] {
        var kinds: [UUID: RuleSuggestionKind] = [:]
        for suggestion in ruleSuggestions where kinds[suggestion.ruleID] == nil { kinds[suggestion.ruleID] = suggestion.kind }
        return kinds
    }

    func ruleTrafficSummary() -> [UUID: RuleTraffic] {
        var out = Dictionary(connectionTotals.byRule().map {
            ($0.rule, RuleTraffic(sent: $0.bytesSent, received: $0.bytesReceived, connections: $0.connections, flows: $0.flows, lastSeen: $0.lastSeen))
        }, uniquingKeysWith: { first, _ in first })
        for (id, rate) in ruleRates { out[id]?.rateUp = rate.up; out[id]?.rateDown = rate.down }
        return out
    }

    func blocklistRuleRows() -> [RuleRow] {
        blocklists.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }.map { list in
            let rule = Rule(id: list.id, name: list.name,
                            notes: tr("Subscribed blocklist with \(list.entryCount) entries, managed on the Blocklists screen."),
                            action: .deny, condition: RuleCondition(direction: list.hasAddressEntries ? .both : .outgoing), isEnabled: list.isEnabled,
                            createdAt: list.updatedAt, lastMatchedAt: list.blockedToday > 0 ? list.updatedAt : nil,
                            matchCount: list.blockedToday, groupID: Self.blocklistsRowGroupID)
            return RuleRow(rule: rule, groupName: tr("Blocklists"), groupColor: .red, groupIsEnabled: true,
                           appName: list.name, serverText: tr("\(list.entryCount) entries"),
                           portText: tr("Any"), lifetimeText: tr("Forever"), suggestion: nil, blocklist: list,
                           isSuspended: ruleSeparators.holder(of: list.id)?.isActive == false)
        }
    }

    static let blocklistsRowGroupID = UUID(uuidString: "00000000-0000-0000-0000-e6b10c6b1157")!
}
