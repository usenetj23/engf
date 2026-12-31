import Foundation
import SystemConfiguration
import ENGFCore

public enum Scanners {
    public static let groupID = UUID(uuidString: "00000000-0000-0000-0000-5ca77e250001")!
    public static let groupName = "Scanners"

    static func isOnlyListed(_ rule: Rule) -> Bool { rule.groupID == groupID && !rule.isEnabled && rule.modifiedAt == nil }

    static func lasting(_ rule: Rule) -> Rule {
        guard rule.groupID == groupID, !rule.isEnabled else { return rule }
        var rule = rule
        rule.lifetime = .forever
        return rule
    }

    static func chosen(_ rule: Rule) -> Rule {
        var rule = lasting(rule)
        guard isOnlyListed(rule) else { return rule }
        rule.modifiedAt = rule.createdAt
        return rule
    }
}

public enum ScannerBlock: Sendable, Equatable {
    case temporary(TimeInterval), permanent, never
}

enum NetworkInfrastructure {
    static func addresses() -> Set<String> {
        func values(_ key: String) -> [String: Any] {
            SCDynamicStoreCopyValue(nil, key as CFString) as? [String: Any] ?? [:]
        }
        let routers = ["IPv4", "IPv6"].compactMap { values("State:/Network/Global/\($0)")["Router"] as? String }
        let resolvers = values("State:/Network/Global/DNS")["ServerAddresses"] as? [String] ?? []
        return Set((routers + resolvers).compactMap { IPAddress(String($0.prefix { $0 != "%" }))?.description })
    }
}

extension AppModel {
    func listScanners(_ patterns: [ThreatPattern]) {
        let new = patterns.filter { scannerRule(for: $0.entity) == nil && !isNeverBlockedAutomatically($0.entity) }
        guard !new.isEmpty else { return }
        changeRulesUnasked {
            for pattern in new where scannerRule(for: pattern.entity) == nil {
                addScannerRule(pattern.entity, notes: pattern.detail, isEnabled: false, lifetime: .forever)
            }
        }
    }

    func blockScanners(_ patterns: [ThreatPattern], policy: AutoBlockPolicy, now: Date) {
        guard policy.enabled else { return }
        let due = patterns.filter { pattern in
            let isDue = scannerRule(for: pattern.entity).map { ($0.isEnabled && $0.lifetime.isExpired(at: now)) || Scanners.isOnlyListed($0) } ?? true
            return isDue && !isNeverBlockedAutomatically(pattern.entity) && !mayBeThisMac(pattern.entity)
        }
        if !due.isEmpty { changeRulesUnasked { blockScanners(due, baseTTL: policy.ttlSeconds, now: now) } }
    }

    private func blockScanners(_ patterns: [ThreatPattern], baseTTL: TimeInterval, now: Date) {
        for pattern in patterns {
            let until = RuleLifetime.until(now.addingTimeInterval(offenseLedger.response(to: pattern.kind, entity: pattern.entity, base: baseTTL, at: now).seconds))
            guard var rule = scannerRule(for: pattern.entity) else {
                addScannerRule(pattern.entity, notes: pattern.detail, isEnabled: true, lifetime: until)
                continue
            }
            if rule.isEnabled, rule.lifetime.isExpired(at: now) {
                rule.lifetime = until
                updateRule(rule, by: .app)
            } else if Scanners.isOnlyListed(rule) {
                rule.isEnabled = true
                rule.lifetime = until
                updateRule(rule, by: .app)
            }
        }
    }

    public func blockAddress(_ address: String, for duration: TimeInterval?) {
        let block: ScannerBlock = duration.map { .temporary($0) } ?? .permanent
        if let rule = scannerRule(for: address) { return setScannerBlock(rule.id, block) }
        addScannerRule(address, notes: stored("Blocked by you"), isEnabled: true,
                       lifetime: duration.map { .until(clock().addingTimeInterval($0)) } ?? .forever)
    }

    public func setScannerBlock(_ ruleID: UUID, _ block: ScannerBlock) {
        guard var rule = rule(id: ruleID) else { return }
        rule.isEnabled = block != .never
        if case .temporary(let duration) = block {
            rule.lifetime = .until(clock().addingTimeInterval(duration))
        } else {
            rule.lifetime = .forever
        }
        updateRule(rule)
    }

    func scannerRule(for address: String) -> Rule? {
        guard let range = CIDR(address) else { return nil }
        return rules.first { $0.groupID == Scanners.groupID && $0.condition.server == .cidr(range) }
    }

    private func isNeverBlockedAutomatically(_ address: String) -> Bool {
        guard let ip = IPAddress(address) else { return true }
        return ip.isLoopback || ip.isMulticast || ip.isBroadcast || AttackPatternGuard.isWellKnownService(address)
            || infrastructureAddresses().contains(ip.description) || (!ip.isLinkLocal && isOwnAddress(ip))
    }

    private func mayBeThisMac(_ address: String) -> Bool {
        guard let ip = IPAddress(address), ip.isLinkLocal else { return false }
        return isOwnAddress(ip)
    }

    func isOwnAddress(_ ip: IPAddress) -> Bool { macAddresses().contains(ip) }

    @discardableResult
    private func addScannerRule(_ address: String, notes: String, isEnabled: Bool, lifetime: RuleLifetime) -> Rule? {
        guard let range = CIDR(address) else { return nil }
        ensureScannersGroup()
        return addRule(Rule(name: "Scanner \(address)", notes: notes, action: .deny,
                     condition: RuleCondition(server: .cidr(range), direction: .both),
                     isEnabled: isEnabled, createdAt: clock(), lifetime: lifetime, groupID: Scanners.groupID), isOnlyListed: !isEnabled)
    }

    private func ensureScannersGroup() {
        guard group(id: Scanners.groupID) == nil else { return }
        let g = RuleGroup(id: Scanners.groupID, name: Scanners.groupName, color: .orange,
                          sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
        groups.append(g)
        persist(.groups([g]))
        for i in profiles.indices where profiles[i].enabledGroupIDs.insert(g.id).inserted { persist(.profiles([profiles[i]])) }
    }
}
