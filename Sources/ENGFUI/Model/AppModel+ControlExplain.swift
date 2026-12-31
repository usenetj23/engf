import Foundation
import ENGFCore

extension AppModel {
    private static let explainScanLimit = 500

    func controlExplain(_ call: ControlCall, namesCommands: Bool = true) async throws -> String {
        let request: ExplainRequest
        switch ExplainRequest.parse(call) {
        case .success(let parsed): request = parsed
        case .failure(let problem): throw ControlFailure.usage(problem.message)
        }
        let configuration = engineConfiguration.inForce(vpnCarriesTraffic: !isNoVPNProfileInForce)
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: configuration) ?? RuleEngine(configuration)
        let explanation: ConnectionExplanation
        switch request {
        case .whatIf(let host, let name, let port, let transport):
            let app = try explainApplication(named: name)
            let (hostName, address) = RuleSimulation.server(from: host)
            var connection = ConnectionRequest(app: app, host: hostName, ip: address, port: port ?? 443, transport: transport ?? .tcp)
            connection.aliases = recordedAliases(of: hostName)
            explanation = ConnectionExplainer.explain(request: connection, engine: engine, now: clock(), namesCommands: namesCommands)
        default:
            await flushPersistence()
            let entry = try await explainEntry(request)
            let app = connections.first { $0.app.id == entry.appID }?.app
            explanation = ConnectionExplainer.explain(entry: entry, app: app, engine: engine, now: clock(), namesCommands: namesCommands)
        }
        return explanation.render(json: call.json, namesCommands: namesCommands)
    }

    private func explainEntry(_ request: ExplainRequest) async throws -> LogEntry {
        switch request {
        case .last:
            guard let entry = try await store.logEntries(LogQuery(), since: .distantPast, limit: 1).first else {
                throw ControlFailure.notFound("The log has no connection yet.")
            }
            return entry
        case .lastDenied(let app):
            let blocked = try await store.logEntries(LogQuery(action: .deny), since: .distantPast, limit: Self.explainScanLimit)
            let wanted = app?.lowercased()
            let exact = blocked.first { entry in wanted.map { entry.appName.lowercased() == $0 || entry.bundleID.lowercased() == $0 } ?? true }
            guard let entry = exact ?? blocked.first(where: { entry in wanted.map { entry.appName.lowercased().contains($0) } ?? true }) else {
                throw ControlFailure.notFound(app.map { "No blocked connection of \(ControlOutput.line($0)) in the log." } ?? "No blocked connection in the log.")
            }
            return entry
        case .entry(let id):
            guard let entry = try await store.logEntries(after: id - 1, limit: 1).first, entry.id == id else {
                throw ControlFailure.notFound("No log entry \(id).")
            }
            return entry
        case .whatIf:
            throw ControlFailure(message: "That is not in the log.")
        }
    }

    private func explainApplication(named name: String) throws -> AppIdentity {
        var matches = knownApps(matching: name, exactly: true)
        if matches.isEmpty { matches = knownApps(matching: name, exactly: false) }
        guard let first = matches.first, Set(matches.map(\.id)).count == 1 else {
            throw ControlFailure.notFound(matches.isEmpty ? "No recorded application is called \(ControlOutput.line(name))." : "More than one recorded application matches \(ControlOutput.line(name)). Use its bundle identifier.")
        }
        return first
    }
}
