import Foundation
import ENGFCore

extension AppModel {
    private static let rememberWords: [String: AlertDecision.Remember] = [
        "once": .once, "1m": .minute1, "5m": .minutes5, "10m": .minutes10, "15m": .minutes15, "30m": .minutes30, "1h": .hour,
        "2h": .hours2, "24h": .day, "1w": .week, "30d": .days30, "logout": .untilLogout, "restart": .untilRestart,
        "quit": .untilQuit, "forever": .forever,
    ]

    func controlReports(_ call: ControlCall) async throws -> String {
        switch (call.path[0], call.path[1]) {
        case ("incident", _): return controlIncidents(json: call.json)
        case ("alerts", "list"): return controlFindings(json: call.json)
        case ("alerts", "pending"): return controlWaiting(json: call.json)
        case ("alerts", _): return try await controlAnswer(call)
        case ("traffic", _): return try controlTraffic(call)
        case ("ai", "models"): return try await controlLocalModels(call)
        case ("ai", _): return await controlAIInventory(json: call.json)
        default: return try await controlLog(call)
        }
    }

    private func controlIncidents(json: Bool) -> String {
        ControlOutput.table(columns: ["id", "title", "subject", "confidence", "first", "last", "findings", "tactics", "state"], rows: incidents.map { incident in
            [.text(incident.id), .text(incident.title), .text(incident.subject.name), .text(incident.confidence.title),
             Self.controlDate(incident.first), Self.controlDate(incident.last), .number(Int64(incident.findings.count)),
             .list(incident.tactics.map { .text($0) }), .text(reviewLabel(of: incident))]
        }, json: json)
    }

    private func controlFindings(json: Bool) -> String {
        ControlOutput.table(columns: ["id", "kind", "severity", "entity", "applications", "at", "message", "state"], rows: securityAlerts.map { alert in
            [.text(alert.id), .text(alert.kind.rawValue), .text(alert.severity.rawValue), .text(alert.entity),
             .list(alert.appNames.map { .text($0) }), Self.controlDate(alert.occurredAt), .text(alert.message),
             .text(reviewLabel(of: alert))]
        }, json: json)
    }

    private func controlWaiting(json: Bool) -> String {
        ControlOutput.table(columns: ["id", "application", "host", "port", "protocol", "direction", "since", "attempts"], rows: pendingAlerts.map { alert in
            [.text(alert.id.uuidString), .text(alert.app.name), .text(alert.endpoint.displayHost),
             .number(Int64(alert.endpoint.servicePort(alert.direction))), .text(alert.endpoint.transport.rawValue),
             .text(alert.direction.rawValue), Self.controlDate(alert.createdAt), .number(Int64(alert.attemptCount))]
        }, json: json)
    }

    private func controlAnswer(_ call: ControlCall) async throws -> String {
        let (alert, decision) = try controlDecision(call)
        let rule = await resolveAlert(alert, decision: decision)
        return rule.map { "answered, rule \($0.id.uuidString)" } ?? "answered"
    }

    func controlDecision(_ call: ControlCall) throws -> (alert: PendingAlert, decision: AlertDecision) {
        let wanted = call.arguments[0].lowercased()
        let found = pendingAlerts.filter { $0.id.uuidString.lowercased() == wanted || (wanted.count >= 6 && $0.id.uuidString.lowercased().hasPrefix(wanted)) }
        guard let alert = found.first else { throw ControlFailure.notFound("No connection with that identifier is waiting.") }
        guard found.count == 1 else { throw ControlFailure(message: "More than one waiting connection matches. Use more of the identifier.") }
        guard let action = ["allow": RuleAction.allow, "deny": .deny][call.arguments[1]] else {
            throw ControlFailure.usage("The answer is allow or deny.")
        }
        guard let remember = Self.rememberWords[call.option("for") ?? "once"] else {
            throw ControlFailure.usage("--for is one of \(Self.rememberWords.keys.sorted().joined(separator: ", ")).")
        }
        let scopes: [String: AlertDecision.ServerScope] = ["host": .host, "domain": .domain, "any": .any]
        guard let scope = scopes[call.option("scope") ?? "host"] else { throw ControlFailure.usage("--scope is host, domain or any.") }
        return (alert, AlertDecision(action: action, serverScope: scope, portScope: .one, remember: remember))
    }


    private func controlTraffic(_ call: ControlCall) throws -> String {
        guard let range = TrafficRange(rawValue: call.option("range") ?? TrafficRange.h24.rawValue) else {
            throw ControlFailure.usage("--range is one of \(TrafficRange.allCases.map(\.rawValue).joined(separator: ", ")).")
        }
        var appID: String?
        if let name = call.option("app") {
            var matches = knownApps(matching: name, exactly: true)
            if matches.isEmpty { matches = knownApps(matching: name, exactly: false) }
            guard let first = matches.first, Set(matches.map(\.id)).count == 1 else {
                throw ControlFailure.notFound("No single recorded application is called \(ControlOutput.line(name)).")
            }
            appID = first.id
        }
        let report = trafficReport(range: range, appID: appID)
        return ControlOutput.record([
            ("range", .text(range.rawValue)), ("application", call.option("app").map { .text($0) } ?? .none),
            ("bytesIn", .number(Int64(clamping: report.totals.bytesIn))), ("bytesOut", .number(Int64(clamping: report.totals.bytesOut))),
            ("connections", .number(Int64(report.totals.connections))), ("denied", .number(Int64(report.totals.denied))),
            ("topApplications", .list(report.topApps.prefix(10).map { app in
                .object(["name": .text(app.app.name), "bytesIn": .number(Int64(clamping: app.bytesIn)), "bytesOut": .number(Int64(clamping: app.bytesOut))])
            })),
            ("topDestinations", .list(report.topDestinations.prefix(10).map { destination in
                .object(["host": .text(destination.host), "country": .text(destination.countryCode),
                         "connections": .number(Int64(destination.connections)), "denied": .flag(destination.denied)])
            })),
        ], json: call.json)
    }


    static func controlLogQuery(_ call: ControlCall) throws -> LogQuery {
        var query = LogQuery(text: call.option("text") ?? "")
        if let word = call.option("action") {
            guard let action = ["allow": RuleAction.allow, "deny": .deny][word] else { throw ControlFailure.usage("--action is allow or deny.") }
            query.action = action
        }
        let fields: [(String, LogField)] = [("app", .application), ("host", .host), ("address", .address), ("port", .port),
                                            ("protocol", .transport), ("direction", .direction), ("country", .country),
                                            ("interface", .interface), ("reason", .reason)]
        for (name, field) in fields {
            for value in call.options[name] ?? [] {
                let allowed: Bool = switch field {
                case .port: UInt16(value) != nil
                case .transport: TransportProtocol(rawValue: value) != nil
                case .direction: TrafficDirection(rawValue: value) != nil
                default: !value.isEmpty
                }
                guard allowed else { throw ControlFailure.usage("--\(ControlOutput.line(name)) \(ControlOutput.line(value)) is not a value the log has.") }
                query = query.including(field, value)
            }
        }
        return query
    }

    private func controlLog(_ call: ControlCall) async throws -> String {
        let query = try Self.controlLogQuery(call)
        var since = Date.distantPast
        if let text = call.option("since") {
            guard let seconds = ControlValues.seconds(text, maximum: 366 * 86_400) else { throw ControlFailure.usage("--since is a time such as 30m, 6h, 7d or 2w.") }
            since = clock().addingTimeInterval(-TimeInterval(seconds))
        }
        var limit = ControlRequest.defaultLogEntries
        if let text = call.option("limit") {
            guard let count = Int(text), (1...ControlRequest.maximumLogEntries).contains(count) else {
                throw ControlFailure.usage("--limit is 1 to \(ControlRequest.maximumLogEntries).")
            }
            limit = count
        }
        let format = call.option("format") ?? (call.json ? "json" : "csv")
        guard ["csv", "json"].contains(format) else { throw ControlFailure.usage("--format is csv or json.") }
        await flushPersistence()
        let entries = try await store.logEntries(query, since: since, limit: limit)
        return format == "csv" ? ControlOutput.log(entries) : Self.controlLogJSON(entries)
    }

    static func controlLogJSON(_ entries: [LogEntry]) -> String {
        let rows: [[String: Any]] = entries.map { e in
            ["id": Int(e.id), "time": e.at.formatted(.iso8601), "action": e.action.rawValue, "application": e.appName, "host": e.host, "address": e.ip,
             "port": Int(e.port), "protocol": e.transport.rawValue, "direction": e.direction.rawValue, "interface": e.interface,
             "country": e.country, "reason": e.reason, "rule_id": e.ruleID?.uuidString ?? "", "bundle_id": e.bundleID, "path": e.path,
             "started_from": e.startedFrom]
        }
        return ControlOutput.encode(rows)
    }
}
