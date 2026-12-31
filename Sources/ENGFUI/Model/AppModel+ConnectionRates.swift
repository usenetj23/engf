
import Foundation
import ENGFCore

extension AppModel {
    func refreshConnectionRates(now: Date, moves: ConnectionMoves, ignoredKinds: Set<SecurityAlertKind>) {
        let policy = settings.connectionRates
        guard policy.isActive else { connectionRates = ConnectionRateTracker(); return }
        let touched = connectionRates.feed(moves, seconds: policy.windowSeconds).map(\.app)
        if let changed = lastNetworkChange, Due.isRecent(changed, within: Self.networkSettleSeconds, now: now) {
            connectionRates.reset()
            return
        }
        var raised: [SecurityAlert] = []
        for app in touched {
            guard app.bundleID != FilterIPC.appBundleID else { connectionRates.forget(app: app.id); continue }
            for finding in connectionRates.evaluate(app: app.id, policy: policy, now: now) {
                if let alert = alert(for: finding, app: app, policy: policy, now: now), !ignoredKinds.contains(alert.kind) {
                    raised.append(alert)
                }
                if finding.kind == .rate, policy.mode == .block { blockForRate(app, policy: policy, now: now) }
            }
        }
        for alert in raised { raiseSticky(alert, keepFirstDate: false) }
        if !raised.isEmpty { notifyThreats(raised, anySeverity: true) }
    }

    private func alert(for finding: ConnectionRateFinding, app: AppIdentity, policy: ConnectionRatePolicy, now: Date) -> SecurityAlert? {
        let name = app.name
        switch finding.kind {
        case .rate:
            if policy.mode == .warn, finding.topHostCount * 2 > finding.count, hasConfirmed(.connectionBurst, entity: finding.topHost) { return nil }
            let message = policy.mode == .block && app.signing.kind != .appleSystem
                ? stored("\(name) opened \(finding.count) new connections within \(policy.windowSeconds) seconds, above the limit of \(policy.maxConnections): its new connections are blocked for \(policy.blockMinutes) minutes")
                : stored("\(name) opened \(finding.count) new connections within \(policy.windowSeconds) seconds, above the limit of \(policy.maxConnections)")
            return SecurityAlert(kind: .connectionRate, severity: .warning,
                                 message: message,
                                 entity: "app:\(name)", appNames: [name], occurredAt: now)
        case .portScan:
            if hasConfirmed(.portScan, entity: finding.subject) { return nil }
            return SecurityAlert(kind: .outboundScan, severity: .warning,
                                 message: stored("\(name) tried \(finding.count) different ports on \(finding.subject) within \(Int(ConnectionRateTracker.scanWindow)) seconds"),
                                 entity: "app:\(name) to \(finding.subject)", appNames: [name], occurredAt: now)
        case .hostSweep:
            return SecurityAlert(kind: .outboundScan, severity: .warning,
                                 message: stored("\(name) tried port \(String(finding.port ?? 0)) on \(finding.count) different hosts of \(finding.subject) within \(Int(ConnectionRateTracker.scanWindow)) seconds"),
                                 entity: "app:\(name) on \(finding.subject)", appNames: [name], occurredAt: now)
        }
    }

    private func hasConfirmed(_ kind: ThreatPatternKind, entity: String?) -> Bool {
        guard let entity else { return false }
        return patternEngine.confirmedPatterns.contains { $0.kind == kind && $0.entity == entity && !$0.isInbound }
    }

    private func blockForRate(_ app: AppIdentity, policy: ConnectionRatePolicy, now: Date) {
        guard app.signing.kind != .appleSystem else { return }
        let name = "\(ConfigurationUsage.rateBlockNamePrefix)\(app.name)"
        guard !rules.contains(where: { $0.name == name && !$0.lifetime.isExpired(at: now) }),
              let group = ruleGroup(forNewRuleOf: app) ?? defaultGroup else { return }
        let until = now.addingTimeInterval(TimeInterval(policy.blockMinutes) * 60)
        let condition = RuleCondition(app: .app(app.ref()), server: .any, port: .any, transport: .any, direction: .outgoing)
        let rule = Rule(name: name, notes: Self.temporaryNote, action: .deny, condition: condition, createdAt: now,
                        lifetime: .until(until), groupID: group.id)
        guard var added = addRule(rule) else { return }
        if isTopToBottom {
            placeOnTop(added)
        } else {
            added.isPriority = true
            updateRule(added, by: .app)
        }
        auditLog?.append("rate limit block", "\(name) until \(until.formatted(date: .abbreviated, time: .shortened))")
    }
}
