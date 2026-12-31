
import Foundation
import ENGFCore

extension AppModel {
    func refreshAttackPatterns(now: Date, ignoredKinds: Set<SecurityAlertKind>, ignoredHosts: Set<String>) -> [SecurityAlert] {
        let policy = AutoBlockPolicy(enabled: settings.attackPatternAutoBlockEnabled,
                                     ttlSeconds: TimeInterval(max(1, settings.attackPatternAutoBlockTTLMinutes)) * 60)
        if patternEngine.policy != policy {
            patternEngine = PatternEngine(policy: policy)
        }

        let moves = ConnectionMoves(connectionsToJudge(now: now))
        let isSettling = lastNetworkChange.map { Due.isRecent($0, within: Self.networkSettleSeconds, now: now) } ?? false
        let (new, droppedBursts) = patternEngine.pass(moves, now: now, isSettling: isSettling)
        if droppedBursts > 0 { auditLog?.append("tripwire settle", "Connection bursts ignored while the network settles after a change") }

        refreshConnectionRates(now: now, moves: moves, ignoredKinds: ignoredKinds)

        for found in new { offenseLedger.record(found.pattern.kind, entity: found.pattern.entity, first: found.first, last: found.last, isLasting: found.isLasting) }
        if !new.isEmpty { persistOffenseLedger() }

        let confirmed = patternEngine.confirmedPatterns
        let alerts = confirmed.filter { pattern in
            let kind = Self.alertKind(for: pattern.kind)
            return pattern.isFresh && !ignoredKinds.contains(kind) && !(kind.entityIsHost && ignoredHosts.contains(pattern.entity))
        }.map { pattern in
            SecurityAlert(kind: Self.alertKind(for: pattern.kind), severity: pattern.severity,
                          message: Localization.inEnglish { "\(pattern.kind.title): \(pattern.detail)" },
                          entity: pattern.entity, appNames: [], occurredAt: pattern.lastSeen)
        }

        let answered = confirmed.filter { $0.response != .none && !alertFeedback.isSuppressed(kind: Self.alertKind(for: $0.kind), entity: $0.entity) }
        listScanners(new.map(\.pattern).filter(\.isInbound))
        blockScanners(answered.filter { $0.response == .scanner }, policy: policy, now: now)
        installAutoBlocks(for: answered.filter { $0.response == .rule }, policy: policy, now: now)
        return alerts
    }

    static let networkSettleSeconds: TimeInterval = 120

    private static func alertKind(for patternKind: ThreatPatternKind) -> SecurityAlertKind {
        switch patternKind {
        case .portScan: .portScan
        case .connectionBurst: .connectionBurst
        case .bruteForce: .bruteForce
        case .exfiltrationBurst: .exfiltrationBurst
        case .synFlood, .icmpFlood: .portScan
        }
    }

    private func installAutoBlocks(for patterns: [ThreatPattern], policy: AutoBlockPolicy, now: Date) {
        guard !patterns.isEmpty, let group = defaultGroup else { return }
        for pattern in patterns {
            guard IPAddress(pattern.entity).map(isOwnAddress) != true else { continue }
            let name = "\(ConfigurationUsage.autoBlockNamePrefix)\(pattern.entity) (\(Localization.inEnglish { pattern.kind.title }))"
            guard !rules.contains(where: { $0.name == name }) else { continue }
            let (tier, seconds) = offenseLedger.response(to: pattern.kind, entity: pattern.entity, base: policy.ttlSeconds, at: now)
            let until = now.addingTimeInterval(seconds), reason = pattern.kind.storedReason(entity: pattern.entity, detail: pattern.detail)
            let server: ServerMatcher = CIDR(pattern.entity).map { .cidr($0) } ?? .host(pattern.entity)
            let notes = tier > 1 ? stored("\(reason): offense #\(tier), escalated block") : reason
            let rule = Rule(name: name,
                            notes: notes,
                            action: .deny,
                            condition: RuleCondition(server: server, direction: .both),
                            lifetime: .until(until),
                            groupID: group.id)
            if let added = addRule(rule) {
                placeOnTop(added)
                auditLog?.append("auto-block added", "\(name) until \(until.formatted(date: .abbreviated, time: .shortened)): \(notes)")
            }
        }
    }

    func persistOffenseLedger() {
        if let text = offenseLedger.saved { persist(.setting(StoreKey.offenseLedger, text)) }
    }
}