import Foundation
import ENGFCore

struct ControlFailure: Error {
    var message: String
    var exit: Int32 = ControlExit.failed

    static func notFound(_ message: String) -> ControlFailure { .init(message: message, exit: ControlExit.notFound) }
    static func usage(_ message: String) -> ControlFailure { .init(message: message, exit: ControlExit.usage) }
}

extension AppModel {
    private static let alwaysReadable: Set<String> = ["status", "mode", "settings", "dns"]

    func controlOperate(_ request: ControlRequest) async -> ControlResponse {
        guard let call = request.call, let spec = ControlCatalog.spec(exactly: call.path), call.problem(for: spec) == nil else {
            return Self.controlReply(ControlFailure.usage("That is not a command eNGF knows."))
        }
        let tightens = call.path == ["lockdown"] && call.arguments == ["on"] || call.path == ["risky", "keep"]
        if spec.access != .read, !tightens, !settings.commandLineMayChange {
            return Self.controlReply(ControlFailure(
                message: "Turn on “engfctl may change protection and read history” in eNGF Settings, Privacy & Data", exit: ControlExit.refused))
        }
        if isContentHidden, !tightens, spec.access != .read || !Self.alwaysReadable.contains(call.path[0]) {
            return Self.controlReply(ControlFailure(message: "eNGF is locked", exit: ControlExit.refused))
        }
        if spec.access == .change, !tightens, isSettingsLocked {
            return Self.controlReply(ControlFailure(message: "eNGF settings are locked", exit: ControlExit.refused))
        }
        lastError = nil
        do {
            let output = try await controlRun(call, payload: request.payload)
            if let error = lastError {
                lastError = nil
                return Self.controlReply(ControlFailure(message: error.message))
            }
            if spec.access == .change {
                auditLog?.append("command line " + call.path.joined(separator: " "), Self.auditDetail(of: call, payload: request.payload))
                tagVersion(.commandLine, note: "engfctl " + call.path.joined(separator: " "))
            }
            return ControlResponse(ok: true, output: output)
        } catch let failure as ControlFailure {
            lastError = nil
            return Self.controlReply(failure)
        } catch {
            lastError = nil
            return Self.controlReply(ControlFailure(message: error.localizedDescription))
        }
    }

    static func controlReply(_ failure: ControlFailure) -> ControlResponse {
        ControlResponse(ok: false, output: failure.message, exit: failure.exit)
    }

    static func auditDetail(of call: ControlCall, payload: String?) -> String {
        var words = call.arguments + call.options.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value.joined(separator: ","))" }
        if let payload { words.append("file \(payload.utf8.count) bytes") }
        return String(words.joined(separator: " ").prefix(300))
    }

    private func controlRun(_ call: ControlCall, payload: String?) async throws -> String {
        switch call.path[0] {
        case "rules": return try controlRules(call, payload: payload)
        case "group", "tag", "appgroup", "hostgroup", "portgroup", "schedule": return try controlObjects(call)
        case "blocklist": return try await controlBlocklists(call)
        case "status", "profile", "service", "mode", "lockdown", "pause", "resume", "detection", "settings", "dns", "risky":
            return try controlProtection(call)
        case "explain": return try await controlExplain(call)
        default: return try await controlReports(call)
        }
    }


    func controlFind<T: Identifiable>(_ items: [T], _ text: String, _ kind: String, name: KeyPath<T, String>) throws -> T where T.ID == UUID {
        if let id = UUID(uuidString: text), let found = items.first(where: { $0.id == id }) { return found }
        var matches = items.filter { $0[keyPath: name].caseInsensitiveCompare(text) == .orderedSame }
        if matches.isEmpty, text.count >= 6, text.allSatisfy({ $0.isHexDigit || $0 == "-" }) {
            matches = items.filter { $0.id.uuidString.lowercased().hasPrefix(text.lowercased()) }
        }
        guard !matches.isEmpty else { throw ControlFailure.notFound("No \(kind) is called or starts with \(text).") }
        guard matches.count == 1 else { throw ControlFailure(message: "More than one \(kind) matches \(text). Use its identifier.") }
        return matches[0]
    }

    func controlFlag(_ call: ControlCall, _ name: String) throws -> Bool? {
        guard let text = call.option(name) else { return nil }
        guard let on = ControlValues.flag(text) else { throw ControlFailure.usage("--\(name) takes on or off.") }
        return on
    }

    static func controlDate(_ date: Date?) -> ControlValue { date.map { .text($0.formatted(.iso8601)) } ?? .none }
}
