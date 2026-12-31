import Foundation
import ENGFCore

struct ControlFailure: Error {
    var message: String
    var exit: Int32 = ControlExit.failed

    static func notFound(_ message: String) -> ControlFailure { .init(message: message, exit: ControlExit.notFound) }
    static func usage(_ message: String) -> ControlFailure { .init(message: message, exit: ControlExit.usage) }
}

extension AppModel {
    func controlOperate(_ request: ControlRequest, from caller: ControlCaller?, by origin: ControlOrigin = .commandLine) async -> ControlResponse {
        guard let call = request.call, case .success(let spec) = call.checked() else {
            return Self.controlReply(ControlFailure.usage("That is not a command eNGF knows."))
        }
        if let refusal = controlRefusal(of: request, by: origin) { return refusal }
        if origin == .aiApp, spec.access == .change, let obstacle = controlQuestionObstacle(from: caller) { return Self.controlReply(obstacle) }
        let short: [Rule]?
        do {
            short = try await controlShort(call, payload: request.payload, from: caller)
            if let refusal = controlRefusal(of: request, by: origin) { return refusal }
            if let refusal = try await controlApproval(of: request, short: short, from: caller, by: origin, refusal: { controlRefusal(of: request, by: origin) }) {
                return refusal
            }
        } catch {
            return Self.controlReply(error)
        }
        lastError = nil
        do {
            let output = try await controlRun(call, payload: request.payload, short: short, by: origin)
            if let error = lastError {
                lastError = nil
                return Self.controlReply(ControlFailure(message: error.message))
            }
            if spec.access == .change {
                auditLog?.append(origin.rawValue + " " + call.path.joined(separator: " "), call.auditDetail(file: request.payload?.utf8.count))
                tagVersion(.commandLine, note: (origin == .aiApp ? "engfctl mcp " : "engfctl ") + call.path.joined(separator: " "))
            }
            let response = ControlResponse(ok: true, output: output)
            return spec.access == .change ? withRulesProblem(response, json: call.json) : response
        } catch {
            lastError = nil
            return Self.controlReply(error)
        }
    }

    static func controlReply(_ error: any Error) -> ControlResponse {
        let failure = error as? ControlFailure ?? ControlFailure(message: error.localizedDescription)
        return ControlResponse(ok: false, output: ControlOutput.line(failure.message), exit: failure.exit)
    }

    private func controlRun(_ call: ControlCall, payload: String?, short: [Rule]?, by origin: ControlOrigin) async throws -> String {
        switch call.path[0] {
        case "rules": return try controlRules(call, payload: payload, short: short)
        case "group", "tag", "appgroup", "hostgroup", "portgroup", "schedule": return try controlObjects(call)
        case "blocklist": return try await controlBlocklists(call)
        case "status", "profile", "service", "mode", "lockdown", "pause", "resume", "detection", "settings", "dns", "risky":
            return try controlProtection(call)
        case "explain": return try await controlExplain(call, namesCommands: origin != .aiApp)
        default: return try await controlReports(call)
        }
    }


    func controlFind<T: Identifiable>(_ items: [T], _ text: String, _ kind: String, name: KeyPath<T, String>) throws -> T where T.ID == UUID {
        let shown = ControlOutput.line(text)
        switch ControlCall.find(text, among: items.map { ($0.id, ControlOutput.line($0[keyPath: name]).caseInsensitiveCompare(shown) == .orderedSame) }) {
        case .one(let place): return items[place]
        case .none: throw ControlFailure.notFound("No \(kind) is called or starts with \(ControlOutput.line(text)).")
        case .several: throw ControlFailure(message: "More than one \(kind) matches \(ControlOutput.line(text)). Use its identifier.")
        }
    }

    func controlGroup(_ text: String) throws -> RuleGroup { try controlFind(groups, text, "rule group", name: \.name) }

    func controlProfile(_ text: String) throws -> Profile { try controlFind(profiles.filter { isHere($0.machineID) }, text, "profile of this Mac", name: \.name) }

    static func controlList(_ text: String) throws -> [String] {
        guard let values = ControlValues.list(text) else { throw ControlFailure(message: "eNGF could not read the values. Nothing was changed.") }
        return values
    }

    func controlFlag(_ call: ControlCall, _ name: String) throws -> Bool? {
        guard let text = call.option(name) else { return nil }
        guard let on = ControlValues.flag(text) else { throw ControlFailure.usage("--\(name) takes on or off.") }
        return on
    }

    static func controlDate(_ date: Date?) -> ControlValue { date.map { .text($0.formatted(.iso8601)) } ?? .none }
}
