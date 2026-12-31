import Foundation
@testable import ENGFCore


extension SecurityAlertKind {
    var oldFamily: String? {
        switch self {
        case .beacon, .dga, .threatHit, .mlAnomaly, .dnsCommand, .idsMatch: "c2"
        case .uploadSpike, .exfiltrationBurst: "exfil"
        case .dnsTunnel, .dnsLookupVolume, .directDNS, .appDoH: "dns"
        case .portScan, .suspiciousPort: "recon"
        case .cleartext, .protocolMismatch: "transport"
        case .repeatedBlock: "denial"
        case .newHost, .watchlistHit: nil
        default: nil
        }
    }
}

extension SecurityAlertKind {
    func oldIsStrong(severity: AlertSeverity) -> Bool {
        switch self {
        case .threatHit, .dnsCommand, .exfiltrationBurst: true
        case .beacon: severity >= .warning
        case .suspiciousPort: severity == .critical
        default: false
        }
    }
}

extension SecurityAlertKind {
    func oldIsMedium(severity: AlertSeverity) -> Bool {
        switch self {
        case .dga, .dnsTunnel, .uploadSpike, .dnsLookupVolume, .directDNS, .appDoH, .protocolMismatch, .idsMatch:
            severity >= .warning
        default: false
        }
    }
}

struct ReferenceChain: Sendable, Codable, Hashable {
    let entityKey: String
    let entity: String
    let families: [String]
    let steps: [ReferenceKillChain.ChainStep]
    let message: String
    let firedAt: Date

    init(entityKey: String, entity: String, families: [String],
                steps: [ReferenceKillChain.ChainStep], message: String, firedAt: Date) {
        self.entityKey = entityKey; self.entity = entity; self.families = families
        self.steps = steps; self.message = message; self.firedAt = firedAt
    }

    func alert(kind: SecurityAlertKind) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: .critical, message: message,
                      entity: entity, appNames: [], occurredAt: firedAt)
    }
}

struct ReferenceKillChain: Sendable {
    struct ChainStep: Sendable, Codable, Hashable {
        var at: Date
        var family: String
        var kind: SecurityAlertKind
        var message: String
        var isStrong: Bool
        var isMedium: Bool

        init(at: Date, family: String, kind: SecurityAlertKind, message: String, isStrong: Bool = false, isMedium: Bool = false) {
            self.at = at; self.family = family; self.kind = kind; self.message = message
            self.isStrong = isStrong; self.isMedium = isMedium
        }

        private enum CodingKeys: String, CodingKey { case at, family, kind, message, isStrong, isMedium }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            at = try c.decode(Date.self, forKey: .at); family = try c.decode(String.self, forKey: .family)
            kind = try c.decode(SecurityAlertKind.self, forKey: .kind); message = try c.decode(String.self, forKey: .message)
            isStrong = try c.decodeIfPresent(Bool.self, forKey: .isStrong) ?? false
            isMedium = try c.decodeIfPresent(Bool.self, forKey: .isMedium) ?? false
        }
    }

    var window: TimeInterval
    var threshold: Int
    var cooldown: TimeInterval
    var enabled: Bool

    private var events: [String: [ChainStep]] = [:]
    private var lastFired: [String: Date] = [:]

    static let chainKindRawValue = "killchain"

    init(window: TimeInterval = 900, threshold: Int = 3, cooldown: TimeInterval = 3600) {
        self.window = window; self.threshold = threshold; self.cooldown = cooldown
        self.enabled = true
    }

    var trackedEntities: Int { events.count }
    var chainsFired: Int { lastFired.count }

    static func entityKey(for alert: SecurityAlert) -> String? {
        if let app = alert.appNames.first?.trimmingCharacters(in: .whitespacesAndNewlines), !app.isEmpty {
            return "proc:\(app.lowercased())"
        }
        let host = alert.entity.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else { return nil }
        return IPAddress(host) != nil ? "ip:\(host)" : "host:\(host)"
    }

    mutating func observe(_ alert: SecurityAlert, now: Date) -> SecurityAlert? {
        guard let result = observeChain(alert, now: now),
              let kind = SecurityAlertKind(rawValue: Self.chainKindRawValue) else { return nil }
        return result.alert(kind: kind)
    }

    mutating func observeChain(_ alert: SecurityAlert, now: Date) -> ReferenceChain? {
        guard enabled, alert.severity != .info, let family = alert.kind.oldFamily else { return nil }
        guard let key = Self.entityKey(for: alert) else { return nil }

        var steps = events[key] ?? []
        steps.append(ChainStep(at: alert.occurredAt, family: family, kind: alert.kind,
                               message: String(alert.message.prefix(120)),
                               isStrong: alert.kind.oldIsStrong(severity: alert.severity),
                               isMedium: alert.kind.oldIsMedium(severity: alert.severity)))
        let cutoff = now.addingTimeInterval(-window)
        steps = steps.filter { $0.at > cutoff }
        events[key] = steps

        let families = Array(Set(steps.map(\.family))).sorted()
        let mediumKinds = Set(steps.filter(\.isMedium).map(\.kind))
        guard families.count >= threshold, steps.contains(where: \.isStrong) || mediumKinds.count >= 2 else { return nil }
        if let fired = lastFired[key], now.timeIntervalSince(fired) < cooldown { return nil }
        lastFired[key] = now

        let timeline = steps.sorted {
            if $0.at != $1.at { return $0.at < $1.at }
            if $0.family != $1.family { return $0.family < $1.family }
            if $0.kind != $1.kind { return $0.kind.rawValue < $1.kind.rawValue }
            return $0.message < $1.message
        }
        events[key] = []

        let display = String(key.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).last ?? Substring(key))
        return ReferenceChain(entityKey: key, entity: display, families: families,
                               steps: timeline,
                               message: Self.renderMessage(entity: display, families: families,
                                                            window: window, timeline: timeline),
                               firedAt: now)
    }

    static func renderMessage(entity: String, families: [String], window: TimeInterval, timeline: [ChainStep]) -> String {
        let count = String(families.count), minutes = String(Int(window / 60))
        var lines = [stored("Correlated attack chain on \(entity): \(count) independent signal families (\(families.joined(separator: ", "))) inside \(minutes) min (treat as an active incident)")]
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.dateFormat = "HH:mm"
        for step in timeline {
            let msg = step.message.count > 80 ? String(step.message.prefix(80)) + "…" : step.message
            lines.append(stored("\(clock.string(from: step.at))  \(step.family)/\(step.kind.storedTitle): \(msg)"))
        }
        return lines.joined(separator: "\n")
    }
}

enum ReferenceIncidents {
    static let defaultWindow: TimeInterval = 86_400

    static func incidents(from findings: [SecurityAlert], window: TimeInterval = defaultWindow) -> [Incident] {
        var groups: [String: (subject: Incident.Subject, findings: [SecurityAlert])] = [:]
        for finding in findings {
            guard let (key, subject) = subject(of: finding) else { continue }
            groups[key, default: (subject, [])].findings.append(finding)
        }
        var result: [Incident] = []
        for (key, group) in groups {
            let sorted = group.findings.sorted { ($0.occurredAt, $0.id) < ($1.occurredAt, $1.id) }
            var run: [SecurityAlert] = []
            for finding in sorted {
                if let previous = run.last, finding.occurredAt.timeIntervalSince(previous.occurredAt) >= window {
                    result.append(make(key: key, subject: group.subject, findings: run))
                    run = []
                }
                run.append(finding)
            }
            if !run.isEmpty { result.append(make(key: key, subject: group.subject, findings: run)) }
        }
        return result.sorted { ($1.last, $0.id) < ($0.last, $1.id) }
    }

    static func subject(of finding: SecurityAlert) -> (String, Incident.Subject)? {
        if let app = finding.appNames.lazy.map({ $0.trimmingCharacters(in: .whitespacesAndNewlines) }).first(where: { !$0.isEmpty }) {
            return ("program:" + app.lowercased(), .program(app))
        }
        let host = finding.entity.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, !host.hasPrefix("app:") else { return nil }
        return ("host:" + host.lowercased(), .host(host))
    }

    static func make(key: String, subject: Incident.Subject, findings: [SecurityAlert]) -> Incident {
        let first = findings.first?.occurredAt ?? .distantPast
        let last = findings.last?.occurredAt ?? first
        var seen = Set<String>()
        let techniques = findings.flatMap(\.kind.attackTechniques).filter { seen.insert($0.id).inserted }
            .sorted { $0.id < $1.id }
        let tactics = Array(Set(techniques.flatMap(\.tactics))).sorted()
        let families = Array(Set(findings.filter { $0.severity != .info }.compactMap(\.kind.oldFamily))).sorted()
        return Incident(id: "\(key)|\(Int(first.timeIntervalSince1970))", subject: subject,
                        title: title(subject: subject, findings: findings), first: first, last: last,
                        findings: findings, techniques: techniques, tactics: tactics, killChainFamilies: families,
                        confidence: confidence(of: findings))
    }

    static func confidence(of findings: [SecurityAlert]) -> IncidentConfidence {
        let counted = findings.filter { $0.severity != .info }
        if counted.contains(where: { $0.kind == .killchain }) { return .high }
        let kinds = Set(counted.map(\.kind)).count
        let severity = counted.map(\.severity).max().map { $0 == .critical ? 2 : 1 } ?? 0
        let families = Set(counted.compactMap(\.kind.oldFamily)).count
        let strong = counted.contains { $0.kind.oldIsStrong(severity: $0.severity) } ? 1 : 0
        let score = kinds + severity + families + strong
        return score >= 7 ? .high : score >= 4 ? .medium : .low
    }

    static func title(subject: Incident.Subject, findings: [SecurityAlert]) -> String {
        let ranked = findings.sorted { ($1.severity, $0.occurredAt) < ($0.severity, $1.occurredAt) }
        var kinds: [SecurityAlertKind] = []
        for finding in ranked where !kinds.contains(finding.kind) { kinds.append(finding.kind) }
        guard let top = kinds.first else { return subject.name }
        let more = kinds.count - 1
        return more == 0 ? "\(subject.name): \(top.title)" : tr("\(subject.name): \(top.title) and \(more) more kinds")
    }
}

enum ReferenceFatigue {
    static func analyze(alerts: [SecurityAlert], now: Date, window: TimeInterval = 86_400) -> AlertFatigue {
        var fatigue = AlertFatigue()
        let start = now.addingTimeInterval(-window)
        let recent = alerts.filter { $0.occurredAt >= start && $0.occurredAt <= now }
        fatigue.total = recent.count
        guard !recent.isEmpty else { return fatigue }

        var byKind: [String: Int] = [:]
        for alert in recent { byKind[alert.kind.rawValue, default: 0] += 1 }
        fatigue.perKind = SecurityAlertKind.allCases.compactMap { kind in
            guard let count = byKind[kind.rawValue] else { return nil }
            return AlertFatigue.KindCount(rawValue: kind.rawValue, title: kind.title, count: count)
        }
        .sorted { $0.count > $1.count }

        let hours = max(1, Int((window / 3_600).rounded()))
        var buckets = [Int](repeating: 0, count: hours)
        for alert in recent {
            let offset = alert.occurredAt.timeIntervalSince(start)
            let hour = min(hours - 1, max(0, Int((offset / 3_600).rounded(.down))))
            buckets[hour] += 1
        }
        let sorted = buckets.sorted()
        func percentile(_ p: Double) -> Double {
            let rank = max(1, Int((p * Double(sorted.count)).rounded(.up)))
            return Double(sorted[min(sorted.count - 1, rank - 1)])
        }
        fatigue.medianPerHour = percentile(0.5)
        fatigue.p90PerHour = percentile(0.9)
        fatigue.fatiguedKinds = fatigue.perKind.filter {
            $0.count >= 10 && Double($0.count) >= 0.4 * Double(fatigue.total)
        }
        return fatigue
    }
}

enum ReferenceMerge {
    static func uniqued(_ alerts: [SecurityAlert]) -> [SecurityAlert] {
        var order: [String] = []
        var byID: [String: SecurityAlert] = [:]
        for alert in alerts {
            guard let existing = byID[alert.id] else {
                order.append(alert.id)
                byID[alert.id] = alert
                continue
            }
            var winner = (alert.severity, alert.occurredAt) > (existing.severity, existing.occurredAt) ? alert : existing
            winner.appNames = Array(Set(existing.appNames + alert.appNames)).sorted()
            byID[alert.id] = winner
        }
        return order.compactMap { byID[$0] }
    }
}

extension SecurityAlertKind {
    var oldEntityIsHost: Bool {
        switch self {
        case .dualUse, .shadowAI, .aiSpike, .unattendedEgress, .flowDrift, .killchain, .volumeDeviation, .dnsLookupVolume, .dataUse, .unusualUpload, .newListeningPort, .industrialProtocol, .connectionRate, .outboundScan, .selfIntegrity, .mcpServer, .changedWhileClosed: false
        case .canaryTampered, .honeyPortProbe, .arpSpoof, .wifiTwin: false
        case .launchItem, .remoteLogin, .malwareFound, .gatekeeperOverridden, .signatureInvalidated, .permissionGranted, .profileAdded, .ownFilesTouched, .secretRead,
             .autostartChanged, .tellingLaunch, .filesEncrypted, .launchStopped, .launchAsked, .launchRuleAdded: false
        case .packageRegistryDirect: false
        case .newCountry: false
        default: true
        }
    }

    var oldSuggestedAction: AIRecommendation {
        switch self {
        case .threatHit, .killchain, .dnsCommand: .block
        case .exfiltrationBurst, .beacon, .dnsTunnel, .dga, .mlAnomaly, .flowDrift, .dualUse,
             .unattendedEgress, .portScan, .connectionBurst, .bruteForce, .suspiciousPort,
             .uploadSpike, .watchlistHit, .aiSpike, .volumeDeviation, .directDNS, .appDoH, .dnsLookupVolume, .sinkholedName,
             .protocolMismatch, .idsMatch, .weakTls, .dataUse, .unusualUpload, .newListeningPort, .industrialProtocol, .connectionRate, .outboundScan, .mcpServer, .newCountry: .monitor
        case .canaryTampered, .honeyPortProbe, .arpSpoof, .wifiTwin, .selfIntegrity, .changedWhileClosed: .monitor
        case .launchItem, .remoteLogin, .malwareFound, .gatekeeperOverridden, .signatureInvalidated, .permissionGranted, .profileAdded, .ownFilesTouched,
             .secretRead, .secretReadThenConnected, .autostartChanged, .tellingLaunch, .filesEncrypted, .launchAsked: .monitor
        case .newHost, .shadowAI, .cleartext, .repeatedBlock, .packageRegistryDirect, .launchStopped, .launchRuleAdded: .log
        case .custom: .none
        }
    }
}
