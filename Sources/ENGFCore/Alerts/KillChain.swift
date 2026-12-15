import Foundation


public extension SecurityAlertKind {
    var killChainFamily: String? {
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

public extension SecurityAlertKind {
    func isStrongKillChainEvidence(severity: AlertSeverity) -> Bool {
        switch self {
        case .threatHit, .dnsCommand, .exfiltrationBurst: true
        case .beacon: severity >= .warning
        case .suspiciousPort: severity == .critical
        default: false
        }
    }
}

public extension SecurityAlertKind {
    func isMediumKillChainEvidence(severity: AlertSeverity) -> Bool {
        switch self {
        case .dga, .dnsTunnel, .uploadSpike, .dnsLookupVolume, .directDNS, .appDoH, .protocolMismatch, .idsMatch:
            severity >= .warning
        default: false
        }
    }
}


public struct KillChainResult: Sendable, Codable, Hashable {
    public let entityKey: String
    public let entity: String
    public let families: [String]
    public let steps: [KillChainCorrelator.ChainStep]
    public let message: String
    public let firedAt: Date

    public init(entityKey: String, entity: String, families: [String],
                steps: [KillChainCorrelator.ChainStep], message: String, firedAt: Date) {
        self.entityKey = entityKey; self.entity = entity; self.families = families
        self.steps = steps; self.message = message; self.firedAt = firedAt
    }

    public func alert(kind: SecurityAlertKind) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: .critical, message: message,
                      entity: entity, appNames: [], occurredAt: firedAt)
    }
}


public struct KillChainCorrelator: Sendable {
    public struct ChainStep: Sendable, Codable, Hashable {
        public var at: Date
        public var family: String
        public var kind: SecurityAlertKind
        public var message: String
        public var isStrong: Bool
        public var isMedium: Bool

        public init(at: Date, family: String, kind: SecurityAlertKind, message: String, isStrong: Bool = false, isMedium: Bool = false) {
            self.at = at; self.family = family; self.kind = kind; self.message = message
            self.isStrong = isStrong; self.isMedium = isMedium
        }

        private enum CodingKeys: String, CodingKey { case at, family, kind, message, isStrong, isMedium }

        public init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            at = try c.decode(Date.self, forKey: .at); family = try c.decode(String.self, forKey: .family)
            kind = try c.decode(SecurityAlertKind.self, forKey: .kind); message = try c.decode(String.self, forKey: .message)
            isStrong = try c.decodeIfPresent(Bool.self, forKey: .isStrong) ?? false
            isMedium = try c.decodeIfPresent(Bool.self, forKey: .isMedium) ?? false
        }
    }

    public var window: TimeInterval
    public var threshold: Int
    public var cooldown: TimeInterval
    public var enabled: Bool

    private var events: [String: [ChainStep]] = [:]
    private var lastFired: [String: Date] = [:]

    static let chainKindRawValue = "killchain"

    public init(window: TimeInterval = 900, threshold: Int = 3, cooldown: TimeInterval = 3600) {
        self.window = window; self.threshold = threshold; self.cooldown = cooldown
        self.enabled = true
    }

    public var trackedEntities: Int { events.count }
    public var chainsFired: Int { lastFired.count }

    public static func entityKey(for alert: SecurityAlert) -> String? {
        if let app = alert.appNames.first?.trimmingCharacters(in: .whitespacesAndNewlines), !app.isEmpty {
            return "proc:\(app.lowercased())"
        }
        let host = alert.entity.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else { return nil }
        return IPAddress(host) != nil ? "ip:\(host)" : "host:\(host)"
    }

    public mutating func observe(_ alert: SecurityAlert, now: Date) -> SecurityAlert? {
        guard let result = observeChain(alert, now: now),
              let kind = SecurityAlertKind(rawValue: Self.chainKindRawValue) else { return nil }
        return result.alert(kind: kind)
    }

    public mutating func observeChain(_ alert: SecurityAlert, now: Date) -> KillChainResult? {
        guard enabled, alert.severity != .info, let family = alert.kind.killChainFamily else { return nil }
        guard let key = Self.entityKey(for: alert) else { return nil }

        var steps = events[key] ?? []
        steps.append(ChainStep(at: alert.occurredAt, family: family, kind: alert.kind,
                               message: String(alert.message.prefix(120)),
                               isStrong: alert.kind.isStrongKillChainEvidence(severity: alert.severity),
                               isMedium: alert.kind.isMediumKillChainEvidence(severity: alert.severity)))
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
        return KillChainResult(entityKey: key, entity: display, families: families,
                               steps: timeline,
                               message: Self.renderMessage(entity: display, families: families,
                                                            window: window, timeline: timeline),
                               firedAt: now)
    }

    static func renderMessage(entity: String, families: [String], window: TimeInterval, timeline: [ChainStep]) -> String {
        var lines = ["Correlated attack chain on \(entity): \(families.count) independent "
                   + "signal families (\(families.joined(separator: ", "))) inside \(Int(window / 60)) min "
                   + "(treat as an active incident)"]
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.dateFormat = "HH:mm"
        for step in timeline {
            let msg = step.message.count > 80 ? String(step.message.prefix(80)) + "…" : step.message
            lines.append("\(clock.string(from: step.at))  \(step.family)/\(step.kind.title): \(msg)")
        }
        return lines.joined(separator: "\n")
    }
}
