import Foundation

public enum ExplanationSource: String, Sendable, CaseIterable {
    case rule, blocklist, lockdown
    case killSwitch = "kill_switch"
    case vpnRequired = "vpn_required"
    case exitCountry = "exit_country"
    case callMode = "call_mode"
    case dataLimit = "data_limit"
    case mode
    case incomingDefault = "incoming_default"
    case localNetworkIncoming = "local_network_incoming"
    case alertTimeout = "alert_timeout"
    case oneTimeDecision = "one_time_decision"
    case protocolMismatch = "protocol_mismatch"
    case bytePattern = "byte_pattern"
    case weakTls = "weak_tls"
    case intrusionPrevention = "intrusion_prevention"
    case monitoring, paused
    case reportOnly = "report_only"
    case filterDisabled = "filter_disabled"
    case systemEssential = "system_essential"
    case unknown

    init(_ verdict: Verdict) {
        if verdict.reason.hasPrefix(ConnectionExplainer.monitoringPrefix) { self = .monitoring; return }
        if verdict.reason.hasPrefix(ConnectionExplainer.reportOnlyPrefix) { self = .reportOnly; return }
        switch verdict.source {
        case .rule: self = verdict.reason.hasPrefix("Only through VPN:") ? .vpnRequired : verdict.reason.hasPrefix("Exit country:") ? .exitCountry : .rule
        case .blocklist: self = .blocklist
        case .modeDefault: self = .mode
        case .incomingDefault: self = .incomingDefault
        case .oneTimeDecision: self = verdict.wasUnanswered ? .alertTimeout : .oneTimeDecision
        case .filterDisabled: self = .filterDisabled
        case .systemEssential: self = .systemEssential
        case .localNetworkIncoming: self = .localNetworkIncoming
        case .paused: self = .paused
        case .lockdown: self = .lockdown
        case .vpnKillSwitch: self = .killSwitch
        case .callMode: self = .callMode
        case .dataLimit: self = .dataLimit
        case .intrusionPrevention: self = .intrusionPrevention
        case .protocolMismatch: self = .protocolMismatch
        case .bytePattern: self = .bytePattern
        case .weakTls: self = .weakTls
        }
    }

    init(reason: String, ruleID: UUID?, action: RuleAction) {
        let table: [(String, ExplanationSource)] = [
            (ConnectionExplainer.monitoringPrefix, .monitoring), (ConnectionExplainer.reportOnlyPrefix, .reportOnly), ("Blocked by blocklist", .blocklist), ("Lockdown is on", .lockdown),
            ("VPN kill switch", .killSwitch), ("Only through VPN:", .vpnRequired), ("Exit country:", .exitCountry),
            ("Call or game mode", .callMode), ("Data limit reached", .dataLimit), ("Dropped by IPS", .intrusionPrevention),
            ("Protocol does not match the port", .protocolMismatch), ("Byte pattern of", .bytePattern), ("Weak TLS negotiated", .weakTls),
            ("Allowed by you", .oneTimeDecision), ("Denied by you", .oneTimeDecision), ("Protection is paused", .paused), ("Filter is off", .filterDisabled), ("Network address setup", .systemEssential),
            ("No rule matched: incoming connections from the local network", .localNetworkIncoming),
            ("No rule matched: incoming", .incomingDefault),
        ]
        if reason == Verdict.unansweredReason(allowed: action == .allow) { self = .alertTimeout; return }
        if let hit = table.first(where: { reason.hasPrefix($0.0) }) { self = hit.1; return }
        if reason.contains("No rule matched: ") { self = .mode; return }
        self = ruleID == nil ? .unknown : .rule
    }
}

public struct ConnectionExplanation: Sendable, Equatable {
    public enum Origin: String, Sendable { case recorded, computed }

    public struct RuleFacts: Sendable, Equatable {
        public var id: UUID
        public var name: String
        public var sentence: String
        public var isEnabled: Bool
        public var exists: Bool
    }

    public struct Today: Sendable, Equatable {
        public var decision: RuleAction
        public var source: ExplanationSource
        public var reason: String
    }

    public var decision: RuleAction
    public var source: ExplanationSource
    public var reason: String
    public var rule: RuleFacts?
    public var listName: String?
    public var listEntry: String?
    public var app: String
    public var bundleID: String
    public var host: String
    public var address: String
    public var port: UInt16
    public var transport: TransportProtocol
    public var direction: TrafficDirection
    public var time: Date
    public var origin: Origin
    public var logEntryID: Int64?
    public var changedSince: String?
    public var today: Today?
    public var alsoMatching: [RuleFacts]
    public var suggestedFix: [String]
    public var suggestedCommands: [String]

    public var configurationChanged: Bool { changedSince != nil }

    private func ruleValue(_ facts: RuleFacts) -> ControlValue {
        .object(["id": .text(facts.id.uuidString), "name": .text(facts.name), "sentence": .text(facts.sentence),
                 "enabled": .flag(facts.isEnabled), "exists": .flag(facts.exists)])
    }

    public var fields: [(String, ControlValue)] {
        [("decision", .text(decision.rawValue)), ("source", .text(source.rawValue)), ("reason", .text(reason)),
         ("rule", rule.map(ruleValue) ?? .none),
         ("list", listName.map { .object(["name": .text($0), "entry": listEntry.map { .text($0) } ?? .none]) } ?? .none),
         ("app", .text(app)), ("bundle_id", .text(bundleID)), ("host", .text(host)), ("address", .text(address)),
         ("port", .number(Int64(port))), ("protocol", .text(transport.rawValue)), ("direction", .text(direction.rawValue)),
         ("time", .text(time.formatted(.iso8601))), ("origin", .text(origin.rawValue)),
         ("log_entry_id", logEntryID.map { .number($0) } ?? .none),
         ("configuration_changed", .flag(changedSince != nil)), ("changed_since", changedSince.map { .text($0) } ?? .none),
         ("today", today.map { .object(["decision": .text($0.decision.rawValue), "source": .text($0.source.rawValue), "reason": .text($0.reason)]) } ?? .none),
         ("matching_rules", .list(alsoMatching.map(ruleValue))),
         ("suggested_fix", .list(suggestedFix.map { .text($0) })), ("suggested_commands", .list(suggestedCommands.map { .text($0) }))]
    }

    public func render(json: Bool) -> String {
        if json { return ControlOutput.record(fields, json: true) }
        var lines = fields.filter { !["suggested_fix", "suggested_commands", "matching_rules", "configuration_changed"].contains($0.0) }
            .filter { $0.1 != .none }.map { "\($0.0)\t\($0.1.plain)" }
        lines += alsoMatching.map { "matching_rule\t\($0.sentence) (\($0.id.uuidString))" }
        lines += suggestedFix.map { "suggested_fix\t\($0)" }
        lines += suggestedCommands.map { "suggested_command\t\($0)" }
        return lines.joined(separator: "\n")
    }
}
