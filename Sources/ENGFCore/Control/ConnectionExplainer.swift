import Foundation

public enum ConnectionExplainer {
    public static func explain(entry: LogEntry, app: AppIdentity?, engine: RuleEngine, now: Date = Date(), namesCommands: Bool = true) -> ConnectionExplanation {
        let configuration = engine.configuration
        let told = ToldReason(entry, by: configuration.rules)
        var result = base(told, app: entry.appName, bundleID: entry.bundleID, host: entry.host, address: entry.ip, port: entry.port,
                          transport: entry.transport, direction: entry.direction, time: entry.at, origin: .recorded, entryID: entry.id)
        result.decision = entry.action
        result.reason = entry.reason
        result.rule = entry.ruleID.map { ruleFacts($0, recorded: told.reason, configuration: configuration) }
        var gaveWay: Rule?
        if let app {
            let request = Self.request(from: entry, app: app)
            let today = RuleSimulation.run(request, engine: engine, now: now).verdict
            result.today = .init(decision: today.action, source: ExplanationSource(today, by: configuration.rules), reason: today.reason)
            gaveWay = ruleThatGaveWay(request, today, engine: engine, now: now)
        }
        advise(&result, ExplanationAdvice(told, result, .recorded(entry), appKey: entry.bundleID.isEmpty ? entry.path : entry.bundleID, gaveWay: gaveWay,
                                          configuration: configuration, namesCommands: namesCommands))
        return result
    }

    public static func explain(request: ConnectionRequest, engine: RuleEngine, now: Date = Date(), namesCommands: Bool = true) -> ConnectionExplanation {
        let configuration = engine.configuration
        let simulation = RuleSimulation.run(request, engine: engine, now: now)
        let verdict = simulation.verdict
        let told = ToldReason(verdict, by: configuration.rules)
        var result = base(told, app: request.app.name, bundleID: request.app.bundleID ?? "", host: request.host ?? "", address: request.ip ?? "",
                          port: request.port, transport: request.transport, direction: request.direction, time: now, origin: .computed, entryID: nil)
        result.decision = verdict.action
        result.reason = verdict.reason
        result.rule = verdict.matchedRuleID.map { ruleFacts($0, recorded: told.reason, configuration: configuration) }
        result.today = .init(decision: verdict.action, source: told.source, reason: verdict.reason)
        result.alsoMatching = simulation.matching.filter { $0.id != verdict.matchedRuleID }.prefix(10).map {
            ruleFacts($0.id, recorded: $0.storedTitle(appGroups: configuration.appGroups), configuration: configuration)
        }
        advise(&result, ExplanationAdvice(told, result, .whatIf, appKey: request.app.bundleID ?? request.app.path,
                                          gaveWay: ruleThatGaveWay(request, verdict, engine: engine, now: now),
                                          configuration: configuration, namesCommands: namesCommands))
        return result
    }


    private static func advise(_ result: inout ConnectionExplanation, _ advice: ExplanationAdvice) {
        (result.isCompared, result.changedSince, result.suggestedFix, result.suggestedCommands) = (advice.isAnswered && (result.today != nil || advice.changedSince != nil), advice.changedSince, advice.texts, advice.commands)
    }

    private static func ruleThatGaveWay(_ request: ConnectionRequest, _ verdict: Verdict, engine: RuleEngine, now: Date) -> Rule? {
        guard request.app.signing.claimed != nil, (verdict.wouldHave ?? verdict.action) == .deny else { return nil }
        return engine.explain(request, now: now).first(where: \.givesWay)?.rule
    }

    private static func base(_ told: ToldReason, app: String, bundleID: String, host: String, address: String, port: UInt16, transport: TransportProtocol,
                             direction: TrafficDirection, time: Date, origin: ConnectionExplanation.Origin, entryID: Int64?) -> ConnectionExplanation {
        ConnectionExplanation(decision: .deny, source: told.source, reason: "", rule: nil, listName: told.list?.name, listEntry: told.list?.entry, app: app,
                              bundleID: bundleID, host: host, address: address, port: port, transport: transport, direction: direction,
                              time: time, origin: origin, logEntryID: entryID, changedSince: nil, today: nil, alsoMatching: [],
                              suggestedFix: [], suggestedCommands: [])
    }

    static func request(from entry: LogEntry, app: AppIdentity) -> ConnectionRequest {
        let isNamed = !entry.host.isEmpty && IPAddress(entry.host) == nil
        var request = ConnectionRequest(app: app, host: isNamed ? entry.host : nil, ip: entry.ip.isEmpty ? nil : entry.ip, port: entry.port,
                                        transport: entry.transport, direction: entry.direction, localPort: entry.localPort == 0 ? nil : entry.localPort)
        if entry.ruleID == nil, [.blocklist, .monitoring, .reportOnly].contains(ToldReason(entry).source) { request.aliases = VerdictReason.aliases(in: entry.reason) }
        return request
    }

    private static func ruleFacts(_ id: UUID, recorded: String, configuration: RuleEngine.Configuration) -> ConnectionExplanation.RuleFacts {
        guard let rule = configuration.rules.first(where: { $0.id == id }) else {
            return .init(id: id, name: "", sentence: recorded, isEnabled: false, exists: false)
        }
        return .init(id: id, name: rule.name, sentence: rule.storedTitle(appGroups: configuration.appGroups), isEnabled: rule.isEnabled, exists: true)
    }
}
