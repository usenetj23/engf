import Foundation
import ENGFCore

nonisolated struct LocalModelSwitch {
    var decision: LocalModelLimit.Decision
    var rule: Rule?
    var restores: Rule?
    var deletes: [UUID]
    var stillAllowed: [String]
    var stillOpen: [String]
    var opening: Rule?
    var wanted: Rule?
    var reach: LocalModel.Reach

    var isOn: Bool { decision.state == .on || decision.state == .ownRule }
    var isHeld: Bool { decision.isHeld }
}

extension AppModel {
    private var decidingEngine: RuleEngine {
        var configuration = ImpactPreview.deciding(engineConfiguration.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce))
        if let managedSettings { configuration = ManagedSettings.applying(managedSettings, to: configuration) }
        return (evaluator as? CachedRuleEvaluator)?.engine(previewing: configuration) ?? RuleEngine(configuration)
    }

    func localModelSwitch(of row: LocalModelReport.Row) -> LocalModelSwitch { localModelSwitch(of: row, in: decidingEngine) }

    func localModelSwitches(_ rows: [LocalModelReport.Row]) -> [LocalModel.ID: LocalModelSwitch] {
        guard !rows.isEmpty else { return [:] }
        let engine = decidingEngine
        return Dictionary(rows.map { ($0.id, localModelSwitch(of: $0, in: engine)) }, uniquingKeysWith: { first, _ in first })
    }

    private func localModelSwitch(of row: LocalModelReport.Row, in engine: RuleEngine) -> LocalModelSwitch {
        let group = row.model.app.flatMap { limitGroup(for: $0, in: engine.configuration) }
        let wanted = LocalModelLimit.rule(for: row.model, groupID: group?.id ?? UUID())
        let applied = Set(row.model.app.map { engine.applicableRules(for: Self.somewhere(for: $0), now: clock()).map(\.id) } ?? [])
        let about = rules.compactMap { rule -> (rule: Rule, candidate: LocalModelLimit.Candidate)? in
            let isMarked = rule.mark == .limitedModel
            guard isMarked || (rule.action == .deny && !BuiltInRules.isBuiltIn(ruleID: rule.id)) else { return nil }
            let difference = wanted.map { LocalModelLimit.Difference.of(rule, from: $0) } ?? .program
            let isOurs = isMarked && (!difference.contains(.program) || row.rules.contains(rule.id))
            guard isOurs || (!isMarked && difference.isEmpty) else { return nil }
            return (rule, .init(isOurs: isOurs, isOn: rule.isEnabled, difference: difference, obstacles: obstacles(to: rule, applied: applied, engine.configuration.profile)))
        }
        let programs = programs(of: row)
        let stillOpen = row.servers.filter { $0.isOutgoing && $0.isOpen }.map { "\($0.sample.app.shownName): \($0.sample.endpoint.displayHost)" }
        var now = LocalModelLimit.Circumstances()
        (now.hasProgram, now.hasGroup) = (row.model.app != nil, group != nil)
        now.isFiltering = status.isFiltering && (managedEnforces || (filterEnabled && pause == nil && !monitorOnly))
        now.isStillOpen = !stillOpen.isEmpty
        var holder = LocalModelLimit.Holder(), openings: [(rule: Rule, opening: LocalModelLimit.Opening)] = []
        func decide() -> LocalModelLimit.Decision {
            LocalModelLimit.decide(row.model.offer, now, about.map(\.candidate), holder: holder, openings: openings.map(\.opening))
        }
        var decision = decide()
        if decision.state == .on || decision.state == .ownRule, let limit = decision.rule.map({ about[$0] }), limit.candidate.obstacles.isEmpty {
            holder = LocalModelLimit.Holder(limit.rule, in: engine.configuration)
            openings = LocalModelLimit.openings(for: row.model, programs: programs, past: limit.rule, in: engine.configuration, profiles: profiles, now: clock())
            decision = decide()
        }
        let first = decision.first.map { openings[$0].rule }
        let stillAllowed = programs.isEmpty ? [] : reachable(row, programs, past: first, in: engine)
        if first.isEmpty, !stillAllowed.isEmpty {
            now.isStillAllowed = true
            decision = decide()
        }
        return LocalModelSwitch(decision: decision, rule: decision.rule.map { about[$0].rule }, restores: decision.restores.map { about[$0].rule },
                                deletes: decision.deletes.map { about[$0].rule.id }, stillAllowed: stillAllowed, stillOpen: Array(Set(stillOpen)).sorted(),
                                opening: first.first, wanted: wanted, reach: row.model.reach)
    }

    private func obstacles(to rule: Rule, applied: Set<UUID>, _ profile: Profile?) -> LocalModelLimit.Obstacles {
        var found: LocalModelLimit.Obstacles = applied.contains(rule.id) ? [] : .notApplied
        let group = group(id: rule.groupID)
        if !isHere(rule.machineID) || !isHere(group?.machineID) { found.insert(.otherMac) }
        if group?.isEnabled != true { found.insert(.groupOff) }
        if profile.map({ !$0.enabledGroupIDs.contains(rule.groupID) }) ?? false { found.insert(.profile) }
        if ruleSeparators.holder(for: rule)?.isActive == false { found.insert(.sectionOff) }
        return found
    }

    private func limitGroup(for app: AppIdentity, in configuration: RuleEngine.Configuration) -> RuleGroup? {
        let subscribed = Set(ruleSubscriptions.map(\.groupID))
        func holds(_ group: RuleGroup) -> Bool {
            isGroupInForce(group.id) && configuration.profile?.enabledGroupIDs.contains(group.id) != false
                && !Self.groupsFilledByEngf.contains(group.id) && !subscribed.contains(group.id)
        }
        return [ruleGroup(forNewRuleOf: app), defaultGroup].compactMap(\.self).first(where: holds) ?? groups.first(where: holds)
    }

    func setLocalModelLimited(_ isLimited: Bool, _ row: LocalModelReport.Row) {
        let now = localModelSwitch(of: row)
        guard isLimited else {
            deleteRules(now.deletes)
            return
        }
        guard now.decision.state == .off, let wanted = now.wanted else { return }
        changeRulesTogether {
            if var rule = now.restores {
                (rule.isEnabled, rule.isPriority) = (true, true)
                if !isGroupInForce(rule.groupID) || activeProfile?.enabledGroupIDs.contains(rule.groupID) == false { rule.groupID = wanted.groupID }
                if updateRule(rule) { placeFirst(rule) }
            } else if let rule = addRule(wanted) {
                placeFirst(rule)
            }
        }
    }

    private func placeFirst(_ rule: Rule) {
        if let holder = ruleSeparators.holder(for: rule), isTopToBottom || !holder.isActive || holder.scheduleID != nil {
            assign([rule.id], toSeparator: nil, by: .app)
        }
        placeOnTop(rule)
    }


    private static let maximumAsked = 100
    static let anywhere = "203.0.113.1", anyNearby = "192.168.0.1"

    static func somewhere(for app: AppIdentity) -> ConnectionRequest { ConnectionRequest(app: app, host: nil, ip: anywhere, port: 443) }

    private func asked(_ row: LocalModelReport.Row) -> ArraySlice<LocalModels.Server> { row.servers.filter(\.isOutgoing).prefix(Self.maximumAsked) }

    private func programs(of row: LocalModelReport.Row) -> [AppIdentity] {
        guard let app = row.model.app else { return [] }
        return asked(row).reduce(into: [app]) { apps, server in
            if !apps.contains(where: { $0.path == server.sample.app.path }) { apps.append(server.sample.app) }
        }
    }

    private func reachable(_ row: LocalModelReport.Row, _ apps: [AppIdentity], past first: [Rule], in engine: RuleEngine) -> [String] {
        let known = asked(row).map { server in
            let endpoint = server.sample.endpoint
            return (app: server.sample.app, name: endpoint.displayHost, request: ConnectionRequest(app: server.sample.app, host: endpoint.host, ip: endpoint.ip, port: endpoint.port, transport: endpoint.transport,
                                                                                                   onLocalSubnet: endpoint.onLocalSubnet ?? false))
        }
        let named = examples(of: first, for: apps, in: engine)
        let others = apps.flatMap { app in
            [(app: app, name: tr("other servers on the internet"), request: Self.somewhere(for: app)),
             (app: app, name: tr("other devices in the local network"), request: ConnectionRequest(app: app, host: nil, ip: Self.anyNearby, port: 443))]
        }
        var seen = Set<String>()
        return (known + named + others).compactMap { app, name, request -> String? in
            guard engine.evaluate(request, now: clock()).action != .deny else { return nil }
            let line = "\(app.shownName): \(name)"
            return seen.insert(line).inserted ? line : nil
        }
    }
}

private extension AppIdentity {
    var shownName: String { helperName ?? name }
}
