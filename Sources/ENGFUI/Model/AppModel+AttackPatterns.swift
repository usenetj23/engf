
import Foundation
import ENGFCore

extension AppModel {
    func refreshAttackPatterns(now: Date, ignoredKinds: Set<SecurityAlertKind>, ignoredHosts: Set<String>) -> [SecurityAlert] {
        let policy = AutoBlockPolicy(enabled: settings.attackPatternAutoBlockEnabled,
                                     ttlSeconds: TimeInterval(max(1, settings.attackPatternAutoBlockTTLMinutes)) * 60)
        if patternEngine.policy != policy {
            patternEngine = PatternEngine(policy: policy)
            patternCursors = [:]
        }

        patternCursors = patternCursors.filter { flows[$0.key] != nil }
        let window = connections.filter { $0.lastSeen >= now.addingTimeInterval(-86_400) }.reversed()
        var newlyConfirmed: [ThreatPattern] = []
        for connection in window where AttackPatternGuard.shouldFeed(connection) {
            let (feed, cursor) = PatternFeedCursor.delta(for: connection, previous: patternCursors[connection.id],
                                                         window: patternEngine.window)
            patternCursors[connection.id] = cursor
            if let feed { newlyConfirmed += patternEngine.observe(feed) }
        }
        if let changed = lastNetworkChange, now.timeIntervalSince(changed) < Self.networkSettleSeconds {
            newlyConfirmed.removeAll { $0.kind == .connectionBurst }
            if patternEngine.forgetConnectionBursts() > 0 {
                auditLog?.append("tripwire settle", "Connection bursts ignored while the network settles after a change")
            }
        }

        refreshConnectionRates(now: now, connections: window, ignoredKinds: ignoredKinds)

        for pattern in newlyConfirmed {
            let critical = pattern.kind == .bruteForce || pattern.kind == .exfiltrationBurst
            let geoFloor = window.contains {
                $0.endpoint.ip == pattern.entity
                    && SecurityAlertEngine.watchlistCountries.contains($0.endpoint.geo?.countryCode ?? "")
            }
            offenseLedger.record(pattern, floorProtected: critical || geoFloor, at: pattern.lastSeen)
        }
        if !newlyConfirmed.isEmpty { persistOffenseLedger() }

        let freshCutoff = now.addingTimeInterval(-86_400)
        var alerts: [SecurityAlert] = []
        for pattern in patternEngine.confirmedPatterns where pattern.lastSeen >= freshCutoff {
            let kind = Self.alertKind(for: pattern.kind)
            if ignoredKinds.contains(kind) { continue }
            if kind.entityIsHost, ignoredHosts.contains(pattern.entity) { continue }
            alerts.append(SecurityAlert(kind: kind,
                                        severity: pattern.kind == .bruteForce || pattern.kind == .exfiltrationBurst ? .critical : .warning,
                                        message: "\(pattern.kind.title): \(pattern.detail)",
                                        entity: pattern.entity,
                                        appNames: [],
                                        occurredAt: pattern.lastSeen))
        }

        let blockCutoff = now.addingTimeInterval(-policy.ttlSeconds)
        let fresh = Set(patternEngine.confirmedPatterns.filter { $0.lastSeen >= blockCutoff }.map(\.id))
        let scans = patternEngine.confirmedPatterns.filter { $0.isInbound == true }
        listScanners(newlyConfirmed.filter { $0.isInbound == true })
        blockScanners(scans.filter {
            $0.lastSeen >= blockCutoff && !alertFeedback.isSuppressed(kind: Self.alertKind(for: $0.kind), entity: $0.entity)
        }, policy: policy, now: now)
        let listed = Set(scans.map(\.id))
        var candidates = patternEngine.autoBlockCandidates(now: now).filter {
            fresh.contains("\($0.patternKind.rawValue)|\($0.entity)") && !listed.contains("\($0.patternKind.rawValue)|\($0.entity)")
                && !alertFeedback.isSuppressed(kind: Self.alertKind(for: $0.patternKind), entity: $0.entity)
        }
        for i in candidates.indices {
            let tier = max(1, offenseLedger.tier(kind: candidates[i].patternKind.rawValue,
                                                 entity: candidates[i].entity, at: now))
            candidates[i].tier = tier
            candidates[i].expiresAt = now.addingTimeInterval(
                offenseLedger.ttl(baseTtl: policy.ttlSeconds, tier: tier))
        }
        installAutoBlocks(for: candidates)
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

    private func installAutoBlocks(for candidates: [AutoBlockRule]) {
        guard !candidates.isEmpty, let group = defaultGroup else { return }
        for candidate in candidates {
            guard !AttackPatternGuard.isProtected(entity: candidate.entity), !["::", "0.0.0.0"].contains(candidate.entity) else { continue }
            let name = "\(ConfigurationUsage.autoBlockNamePrefix)\(candidate.entity) (\(candidate.patternKind.title))"
            guard !rules.contains(where: { $0.name == name }) else { continue }
            let server: ServerMatcher = CIDR(candidate.entity).map { .cidr($0) } ?? .host(candidate.entity)
            let notes = candidate.tier > 1
                ? "\(candidate.reason): offense #\(candidate.tier), escalated block"
                : candidate.reason
            let rule = Rule(name: name,
                            notes: notes,
                            action: .deny,
                            condition: RuleCondition(server: server, direction: .both),
                            lifetime: .until(candidate.expiresAt),
                            groupID: group.id)
            if let added = addRule(rule) {
                placeOnTop(added)
                auditLog?.append("auto-block added", "\(name) until \(candidate.expiresAt.formatted(date: .abbreviated, time: .shortened)): \(notes)")
            }
        }
    }

    func persistOffenseLedger() {
        if let json = try? JSONEncoder().encode(offenseLedger) {
            persist(.setting(StoreKey.offenseLedger, String(decoding: json, as: UTF8.self)))
        }
    }
}