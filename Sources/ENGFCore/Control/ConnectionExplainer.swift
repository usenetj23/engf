import Foundation

public enum ConnectionExplainer {
    static let monitoringPrefix = "Monitoring mode:"
    static let reportOnlyPrefix = "Report only:"

    static func wrappingPrefix(_ kind: ExplanationSource) -> String? {
        switch kind { case .monitoring: monitoringPrefix; case .reportOnly: reportOnlyPrefix; default: nil }
    }

    public static func explain(entry: LogEntry, app: AppIdentity?, engine: RuleEngine, now: Date = Date()) -> ConnectionExplanation {
        let configuration = engine.configuration
        let kind = ExplanationSource(reason: entry.reason, ruleID: entry.ruleID, action: entry.action)
        var effective = entry.action
        var inner = entry.reason
        if let prefix = wrappingPrefix(kind), let range = entry.reason.range(of: "\(prefix) “"), let end = entry.reason.range(of: "” would have ") {
            inner = String(entry.reason[range.upperBound..<end.lowerBound])
            let tail = entry.reason[end.upperBound...]
            effective = tail.hasPrefix("denied") ? .deny : tail.hasPrefix("asked") ? .ask : .allow
        }
        let basis = wrappingPrefix(kind) != nil ? ExplanationSource(reason: inner, ruleID: entry.ruleID, action: effective) : kind
        let list = listFacts(reason: inner, kind: basis, configuration: configuration)
        var result = base(app: entry.appName, bundleID: entry.bundleID, host: entry.host, address: entry.ip, port: entry.port,
                          transport: entry.transport, direction: entry.direction, time: entry.at, origin: .recorded, entryID: entry.id)
        result.decision = entry.action
        result.source = kind
        result.reason = entry.reason
        result.listName = list.name
        result.listEntry = list.entry
        result.rule = entry.ruleID.map { ruleFacts($0, recorded: inner, configuration: configuration) }
        if let app {
            let today = RuleSimulation.run(request(from: entry, app: app), engine: engine, now: now).verdict
            result.today = .init(decision: today.action, source: ExplanationSource(today), reason: today.reason)
        }
        result.changedSince = changeWarning(entry: entry, kind: basis, list: list, rule: result.rule, today: result.today, engine: engine)
        fill(&result, basis: basis, effective: effective, appKey: entry.bundleID.isEmpty ? entry.path : entry.bundleID, configuration: configuration)
        return result
    }

    public static func explain(request: ConnectionRequest, engine: RuleEngine, now: Date = Date()) -> ConnectionExplanation {
        let configuration = engine.configuration
        let simulation = RuleSimulation.run(request, engine: engine, now: now)
        let verdict = simulation.verdict
        let kind = ExplanationSource(verdict)
        let effective = verdict.wouldHave ?? verdict.action
        var inner = verdict.reason
        if let prefix = wrappingPrefix(kind), let range = verdict.reason.range(of: "\(prefix) “"), let end = verdict.reason.range(of: "” would have ") {
            inner = String(verdict.reason[range.upperBound..<end.lowerBound])
        }
        var basis = kind
        if wrappingPrefix(kind) != nil { basis = ExplanationSource(reason: inner, ruleID: verdict.matchedRuleID, action: effective) }
        let list = listFacts(reason: inner, kind: basis, configuration: configuration)
        var result = base(app: request.app.name, bundleID: request.app.bundleID ?? "", host: request.host ?? "", address: request.ip ?? "",
                          port: request.port, transport: request.transport, direction: request.direction, time: now, origin: .computed, entryID: nil)
        result.decision = verdict.action
        result.source = kind
        result.reason = verdict.reason
        result.listName = list.name
        result.listEntry = list.entry
        result.rule = verdict.matchedRuleID.map { ruleFacts($0, recorded: inner, configuration: configuration) }
        result.today = .init(decision: verdict.action, source: kind, reason: verdict.reason)
        result.alsoMatching = simulation.matching.filter { $0.id != verdict.matchedRuleID }.prefix(10).map {
            ruleFacts($0.id, recorded: $0.title(appGroups: configuration.appGroups), configuration: configuration)
        }
        fill(&result, basis: basis, effective: effective, appKey: request.app.bundleID ?? request.app.path, configuration: configuration)
        return result
    }


    private static func base(app: String, bundleID: String, host: String, address: String, port: UInt16, transport: TransportProtocol,
                             direction: TrafficDirection, time: Date, origin: ConnectionExplanation.Origin, entryID: Int64?) -> ConnectionExplanation {
        ConnectionExplanation(decision: .deny, source: .unknown, reason: "", rule: nil, listName: nil, listEntry: nil, app: app,
                              bundleID: bundleID, host: host, address: address, port: port, transport: transport, direction: direction,
                              time: time, origin: origin, logEntryID: entryID, changedSince: nil, today: nil, alsoMatching: [],
                              suggestedFix: [], suggestedCommands: [])
    }

    static func request(from entry: LogEntry, app: AppIdentity) -> ConnectionRequest {
        let isNamed = !entry.host.isEmpty && IPAddress(entry.host) == nil
        return ConnectionRequest(app: app, host: isNamed ? entry.host : nil, ip: entry.ip.isEmpty ? nil : entry.ip, port: entry.port,
                          transport: entry.transport, direction: entry.direction, localPort: entry.localPort == 0 ? nil : entry.localPort)
    }

    private static func ruleFacts(_ id: UUID, recorded: String, configuration: RuleEngine.Configuration) -> ConnectionExplanation.RuleFacts {
        guard let rule = configuration.rules.first(where: { $0.id == id }) else {
            return .init(id: id, name: "", sentence: recorded, isEnabled: false, exists: false)
        }
        return .init(id: id, name: rule.name, sentence: rule.title(appGroups: configuration.appGroups), isEnabled: rule.isEnabled, exists: true)
    }

    private static func listFacts(reason: String, kind: ExplanationSource, configuration: RuleEngine.Configuration) -> (name: String?, entry: String?) {
        guard kind == .blocklist, let open = reason.range(of: "Blocked by blocklist “"), let close = reason.range(of: "” (matches ", range: open.upperBound..<reason.endIndex)
        else { return (nil, nil) }
        let name = String(reason[open.upperBound..<close.lowerBound])
        var entry = String(reason[close.upperBound...])
        if entry.hasSuffix(")") { entry.removeLast() }
        return (name, entry)
    }


    private static func changeWarning(entry: LogEntry, kind: ExplanationSource, list: (name: String?, entry: String?),
                                      rule: ConnectionExplanation.RuleFacts?, today: ConnectionExplanation.Today?, engine: RuleEngine) -> String? {
        let configuration = engine.configuration
        var notes: [String] = []
        if [.rule, .vpnRequired, .exitCountry].contains(kind), let rule {
            if !rule.exists {
                notes.append("The rule that decided it no longer exists")
            } else if let found = configuration.rules.first(where: { $0.id == rule.id }) {
                if !found.isEnabled { notes.append("The rule that decided it is turned off now") }
                if let changed = found.modifiedAt, changed > entry.at { notes.append("The rule that decided it was changed after this was recorded") }
                else if kind == .rule, !entry.reason.hasSuffix(found.title(appGroups: configuration.appGroups)) { notes.append("The rule that decided it reads differently now") }
            }
        }
        if kind == .blocklist, let name = list.name {
            if let found = configuration.blocklists.first(where: { $0.name == name }) {
                if !found.isEnabled { notes.append("Blocklist “\(name)” is turned off now") }
                else if let value = list.entry, !found.entries.contains(where: { $0.value == value }) { notes.append("Blocklist “\(name)” no longer has the entry \(value)") }
            } else {
                notes.append("Blocklist “\(name)” no longer exists")
            }
        }
        let replayable: Set<ExplanationSource> = [.rule, .blocklist, .mode, .lockdown, .incomingDefault]
        if let today, replayable.contains(kind), today.decision != entry.action || today.source != kind {
            notes.append("The rules in force now would \(verb(today.decision)) it: \(today.reason)")
        }
        guard !notes.isEmpty else { return nil }
        return notes.joined(separator: ". ") + ". The decision below is what was recorded, not what the rules say now."
    }

    private static func verb(_ action: RuleAction) -> String {
        switch action { case .allow: "allow"; case .deny: "block"; case .ask: "ask about"; case .pass: "note" }
    }

    private static func fill(_ result: inout ConnectionExplanation, basis: ExplanationSource, effective: RuleAction,
                             appKey: String, configuration: RuleEngine.Configuration) {
        let context = ExplanationAdvice.Context(
            app: result.app, appKey: appKey.isEmpty ? nil : appKey, host: result.host, address: result.address,
            port: result.port, direction: result.direction, rule: result.rule, listName: result.listName, listEntry: result.listEntry,
            reason: result.reason, alertTimeout: configuration.alertTimeout, allowUnanswered: configuration.allowUnanswered,
            isPriority: result.rule.flatMap { facts in configuration.rules.first { $0.id == facts.id }?.isPriority } ?? false)
        let advice = ExplanationAdvice.make(source: result.source, basis: basis, decision: effective, context)
        result.suggestedFix = advice.text
        result.suggestedCommands = advice.commands
    }
}
