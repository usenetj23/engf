import Foundation
import ENGFCore

public enum ShortcutFeature: String, Sendable, CaseIterable {
    case keepEvidence, tlsPosture, connectionRates, protocolMustMatchPort, routingByRules

    public var title: String {
        switch self {
        case .keepEvidence: tr("Keep Evidence")
        case .tlsPosture: tr("TLS Posture")
        case .connectionRates: tr("Connection Rates")
        case .protocolMustMatchPort: tr("Protocol Must Match Port")
        case .routingByRules: tr("Routing by Rules")
        }
    }
}

extension AppModel {

    public var shortcutDetectionKinds: [(id: String, title: String)] { SecurityAlertKind.allCases.map { ($0.rawValue, $0.title) } }

    public func shortcutFindings(atLeast priority: AlertSeverity?, limit: Int) throws -> [String] {
        try requireReading()
        return securityAlerts
            .filter { alert in priority.map { alert.severity >= $0 } ?? true }
            .sorted { $0.occurredAt > $1.occurredAt }
            .prefix(max(0, limit))
            .map { [$0.severity.title, $0.kind.title, reviewLabel(of: $0), $0.entity, $0.appNames.joined(separator: " "), shown($0.message)]
                .filter { !$0.isEmpty }.joined(separator: ", ") }
    }

    public func shortcutIncidents(limit: Int) throws -> [String] {
        try requireReading()
        return incidents.prefix(max(0, limit)).map {
            tr("\($0.title), confidence \($0.confidence.title), \(reviewLabel(of: $0)), \($0.findings.count) findings, last \($0.last.formatted(date: .abbreviated, time: .shortened))")
        }
    }

    @discardableResult
    public func shortcutSetDetection(_ kindID: String, notify: Bool?, webhook: Bool?, block: DetectionPolicy.Block?, capture: Bool? = nil) throws -> String {
        guard let kind = SecurityAlertKind(rawValue: kindID) else { throw ShortcutError.unknownItem }
        guard notify != nil || webhook != nil || block != nil || capture != nil else { throw ShortcutError.nothingToSet }
        let old = detectionPolicy(for: kind)
        var new = old
        if let notify { new.notify = notify }
        if let webhook { new.webhook = webhook }
        if let block { new.block = block }
        if let capture { new.capture = capture && kind.entityIsHost }
        guard new != old else { return describe(kind, new) }
        let order: [DetectionPolicy.Block] = [.none, .day, .forever]
        let loosens = (old.notify && !new.notify) || (old.webhook && !new.webhook) || (old.capture && !new.capture)
            || (order.firstIndex(of: new.block) ?? 0) < (order.firstIndex(of: old.block) ?? 0)
        if loosens { try requireLowering() } else { try requireUnlocked() }
        setDetectionPolicy(new, for: kind)
        auditShortcut("detection \(kind.rawValue) \(Localization.inEnglish { describe(kind, new) })")
        return describe(kind, new)
    }

    private func describe(_ kind: SecurityAlertKind, _ p: DetectionPolicy) -> String {
        tr("\(kind.title): notify \(Self.onOff(p.notify)), webhook \(Self.onOff(p.webhook)), block \(DetectionsScreen.title(of: p.block)), capture \(Self.onOff(p.capture))")
    }

    static func onOff(_ isOn: Bool) -> String { isOn ? tr("on") : tr("off") }


    @discardableResult
    public func shortcutSet(_ feature: ShortcutFeature, on: Bool) throws -> String {
        let now = shortcutIsOn(feature)
        guard now != on else { return "\(feature.title): \(Self.onOff(on))" }
        if on {
            try requireUnlocked()
            switch feature {
            case .keepEvidence: guard settings.inspectionEnabled, settings.intrusionDetection else { throw ShortcutError.needsInspection }
            case .tlsPosture, .protocolMustMatchPort: guard settings.inspectionEnabled else { throw ShortcutError.needsInspection }
            case .connectionRates, .routingByRules: break
            }
        } else {
            try requireLowering()
        }
        updateSettings(by: .user) { s in
            switch feature {
            case .keepEvidence: s.keepsEvidence = on
            case .tlsPosture: s.recordsTlsPosture = on
            case .connectionRates: s.connectionRates.mode = on ? .warn : .off
            case .protocolMustMatchPort: s.inspectionBlocksMismatch = on
            case .routingByRules: s.routingEnabled = on
            }
        }
        auditShortcut("feature \(feature.rawValue) \(on ? "on" : "off")")
        return "\(feature.title): \(Self.onOff(shortcutIsOn(feature)))"
    }

    public func shortcutIsOn(_ feature: ShortcutFeature) -> Bool {
        switch feature {
        case .keepEvidence: settings.keepsEvidence
        case .tlsPosture: settings.recordsTlsPosture
        case .connectionRates: settings.connectionRates.mode != .off
        case .protocolMustMatchPort: settings.inspectionBlocksMismatch
        case .routingByRules: settings.routingEnabled
        }
    }

    @discardableResult
    public func shortcutSetSyslog(on: Bool, server: String?) throws -> String {
        let draft = server?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if on {
            if draft.isEmpty {
                guard !settings.syslogTarget.isEmpty else { throw ShortcutError.badValue }
                return tr("Syslog: on")
            }
            guard SyslogTarget(draft, transport: settings.syslogTransport, pin: settings.syslogPinnedSHA256) != nil else { throw ShortcutError.badValue }
        }
        guard settings.syslogTarget != (on ? draft : "") else { return on ? tr("Syslog: on") : tr("Syslog: off") }
        try requireLowering()
        updateSettings(by: .user) { $0.syslogTarget = on ? draft : "" }
        auditShortcut("syslog \(on ? "on" : "off")")
        return on ? tr("Syslog: on") : tr("Syslog: off")
    }


    public func shortcutRouting() throws -> [String] {
        try requireReading()
        var lines = [tr("Routing: \(routingStatusText)")]
        for rule in rules where rule.isEnabled {
            guard let via = rule.routeVia else { continue }
            let link = linkQualityDescription(of: rule)?.state ?? tr("no link switch")
            lines.append(tr("\(rule.displayName(appGroups: appGroups)): via \(routeText(via)), link in use: \(link)"))
        }
        return lines
    }

    public func shortcutTags() throws -> [String] {
        try requireReading()
        return appTags.map { tr("\($0): \(appGroups(tagged: $0).count) groups, \(rules(targetingTag: $0).count) rules") }
    }
}
