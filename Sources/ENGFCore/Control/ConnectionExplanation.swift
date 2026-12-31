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
    case appClosed = "app_closed"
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

    init(naming verdict: Verdict) {
        self = switch verdict.source {
        case .rule: .rule
        case .blocklist: .blocklist
        case .modeDefault: .mode
        case .incomingDefault: .incomingDefault
        case .oneTimeDecision: verdict.wasUnanswered ? .alertTimeout : .oneTimeDecision
        case .filterDisabled: .filterDisabled
        case .systemEssential: .systemEssential
        case .localNetworkIncoming: .localNetworkIncoming
        case .paused: .paused
        case .lockdown: .lockdown
        case .vpnKillSwitch: .killSwitch
        case .callMode: .callMode
        case .dataLimit: .dataLimit
        case .intrusionPrevention: .intrusionPrevention
        case .protocolMismatch: .protocolMismatch
        case .bytePattern: .bytePattern
        case .weakTls: .weakTls
        }
    }

    init(_ verdict: Verdict, by rules: [Rule]? = nil) { self = ToldReason(verdict, by: rules).source }

    init(reason: String, ruleID: UUID?, action: RuleAction) { self = ToldReason(reason, hasRule: ruleID != nil, action: action).source }

    var wireCode: UInt8 { UInt8(clamping: Self.allCases.firstIndex(of: self) ?? Self.allCases.count) }

    init?(_ wire: inout WireReader) {
        guard let number = wire.number(UInt8.self), let source = Self.allCases.dropFirst(Int(number)).first else { return nil }
        self = source
    }
}

struct ToldReason {
    let source: ExplanationSource
    let basis: ExplanationSource
    let action: RuleAction
    let reason: String
    var list: (name: String, entry: String)?

    init(_ verdict: Verdict, by rules: [Rule]? = nil) {
        self.init(verdict.reason, hasRule: verdict.matchedRuleID != nil, ruleAction: Self.action(of: verdict.matchedRuleID, in: rules), action: verdict.action,
                  named: ExplanationSource(naming: verdict))
    }

    init(_ entry: LogEntry, by rules: [Rule]? = nil) {
        self.init(entry.reason, hasRule: entry.ruleID != nil, ruleAction: Self.action(of: entry.ruleID, in: rules), action: entry.action)
    }

    private static func action(of id: UUID?, in rules: [Rule]?) -> RuleAction? { id.flatMap { id in rules?.first { $0.id == id }?.action } }

    init(_ reason: String, hasRule: Bool, ruleAction: RuleAction? = nil, action: RuleAction, named: ExplanationSource? = nil) {
        var answer = ControlLibrary.reason.ask {
            $0.exactText(reason)
            $0.flag(hasRule)
            $0.action(action)
            $0.optional(named) { $0.byte($1.wireCode) }
            if hasRule { $0.optional(ruleAction) { $0.action($1) } }
        } ?? WireReader([])
        guard let source = ExplanationSource(&answer), let basis = ExplanationSource(&answer), let done = answer.number(UInt8.self).flatMap(RuleAction.init(wireCode:)),
              let inner = answer.text(), let hasList = answer.flag() else {
            (self.source, self.basis, self.action, self.reason) = (.unknown, .unknown, action, reason)
            return
        }
        (self.source, self.basis, self.action, self.reason) = (source, basis, done, inner)
        if hasList, let name = answer.text(), let entry = answer.text() { list = (name, entry) }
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

    var isCompared = true

    public var configurationChanged: Bool? { isCompared ? changedSince != nil : nil }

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
         ("configuration_changed", configurationChanged.map { .flag($0) } ?? .none), ("changed_since", changedSince.map { .text($0) } ?? .none),
         ("today", today.map { .object(["decision": .text($0.decision.rawValue), "source": .text($0.source.rawValue), "reason": .text($0.reason)]) } ?? .none),
         ("matching_rules", .list(alsoMatching.map(ruleValue))),
         ("suggested_fix", .list(suggestedFix.map { .text($0) })), ("suggested_commands", .list(suggestedCommands.map { .text($0) }))]
    }

    public func render(json: Bool, namesCommands: Bool = true) -> String {
        if json { return ControlOutput.record(namesCommands ? fields : fields.filter { $0.0 != "suggested_commands" }, json: true) }
        var lines = fields.filter { !["suggested_fix", "suggested_commands", "matching_rules", "configuration_changed"].contains($0.0) }
            .filter { $0.1 != .none }.map { "\($0.0)\t\($0.1.plain)" }
        lines += alsoMatching.map { "matching_rule\t\(ControlOutput.line($0.sentence)) (\($0.id.uuidString))" }
        lines += suggestedFix.map { "suggested_fix\t\(ControlOutput.line($0))" }
        lines += suggestedCommands.filter { !$0.unicodeScalars.contains { $0.properties.generalCategory == .control } }.map { "suggested_command\t\($0)" }
        return lines.joined(separator: "\n")
    }
}
