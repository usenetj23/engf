import Foundation

public struct ControlCall: Codable, Equatable, Sendable {
    public var path: [String]
    public var arguments: [String]
    public var options: [String: [String]]
    public var json: Bool

    public init(path: [String], arguments: [String] = [], options: [String: [String]] = [:], json: Bool = false) {
        self.path = path; self.arguments = arguments; self.options = options; self.json = json
    }

    public func option(_ name: String) -> String? { options[name]?.last }

    public static let maximumTextLength = 1_024
    public static let maximumValues = 64

    public enum Problem: Error, Equatable, Sendable {
        case unknownCommand
        case wrongArguments(usage: String)
        case unknownOption(String, usage: String)
        case missingValue(String)
        case tooLong
        public var message: String {
            switch self {
            case .unknownCommand: "Unknown command."
            case .wrongArguments(let usage): "Wrong arguments: \(usage)"
            case .unknownOption(let name, let usage): "Unknown option --\(name): \(usage)"
            case .missingValue(let name): "--\(name) needs a value."
            case .tooLong: "A value is too long, holds a control character or there are too many."
            }
        }
    }

    public static func parse(_ words: [String]) -> Result<ControlCall, Problem> {
        guard let spec = ControlCatalog.spec(startingWith: words) else { return .failure(.unknownCommand) }
        var arguments: [String] = [], options: [String: [String]] = [:], json = false
        var rest = Array(words.dropFirst(spec.path.count))[...]
        while let word = rest.popFirst() {
            if word == "--" { arguments += rest; break }
            guard word.hasPrefix("--"), word.count > 2 else { arguments.append(word); continue }
            var name = String(word.dropFirst(2)), value: String?
            if let equals = name.firstIndex(of: "=") { value = String(name[name.index(after: equals)...]); name = String(name[..<equals]) }
            if name == "json", value == nil { json = true; continue }
            guard spec.options.contains(name) || spec.flags.contains(name) else { return .failure(.unknownOption(name, usage: spec.usage)) }
            if spec.flags.contains(name), value == nil { options[name, default: []].append("on"); continue }
            if value == nil { value = rest.popFirst() }
            guard let value else { return .failure(.missingValue(name)) }
            options[name, default: []].append(value)
        }
        let call = ControlCall(path: spec.path, arguments: arguments, options: options, json: json)
        if let problem = call.problem(for: spec) { return .failure(problem) }
        return .success(call)
    }

    public func problem(for spec: ControlCommandSpec? = nil) -> Problem? {
        guard let spec = spec ?? ControlCatalog.spec(exactly: path) else { return .unknownCommand }
        guard spec.arguments.contains(arguments.count) else { return .wrongArguments(usage: spec.usage) }
        if let name = options.keys.first(where: { !spec.options.contains($0) && !spec.flags.contains($0) }) { return .unknownOption(name, usage: spec.usage) }
        let texts = arguments + options.values.flatMap { $0 }
        let tooMany = texts.count > Self.maximumValues || options.values.contains { $0.count > Self.maximumValues }
        let unsafe = texts.contains { $0.count > Self.maximumTextLength || $0.unicodeScalars.contains { $0.value < 0x20 } }
        return tooMany || unsafe ? .tooLong : nil
    }
}

public enum ControlAccess: String, Codable, Sendable {
    case read
    case history
    case change
}

public struct ControlCommandSpec: Sendable {
    public let path: [String]
    public let signature: String
    public let arguments: ClosedRange<Int>
    public let options: [String]
    public let flags: [String]
    public let access: ControlAccess
    public let takesFile: Bool
    public let needsFile: Bool
    public let summary: String

    public var usage: String {
        let names = flags.map { "[--\($0)]" } + options.filter { $0 != "file" }.map { "[--\($0) <value>]" }
        return (["engfctl"] + path + [signature].filter { !$0.isEmpty } + (takesFile ? [needsFile ? "--file <path or ->" : "[--file <path or ->]"] : []) + names + ["[--json]"])
            .joined(separator: " ")
    }
}

public enum ControlCatalog {
    private static func spec(_ path: String, _ signature: String = "", _ arguments: ClosedRange<Int> = 0...0, _ options: [String] = [],
                             _ access: ControlAccess, flags: [String] = [], file: Bool = false, needsFile: Bool = true, _ summary: String) -> ControlCommandSpec {
        ControlCommandSpec(path: path.split(separator: " ").map(String.init), signature: signature, arguments: arguments,
                           options: file ? options + ["file"] : options, flags: flags, access: access, takesFile: file,
                           needsFile: file && needsFile, summary: summary)
    }

    private static func spec(_ path: String, _ access: ControlAccess, _ summary: String) -> ControlCommandSpec {
        spec(path, "", 0...0, [], access, summary)
    }

    public static let specs: [ControlCommandSpec] = [
        spec("status", .read, "The filter, mode, lockdown, pause and counts."),
        spec("rules list", "", 0...0, ["group", "action", "text"], .read, "List rules."),
        spec("rules show", "<rule>", 1...1, [], .read, "One rule in full."),
        spec("rules add", "", 0...0, [], .change, file: true, "Add rules from the short JSON form of the Paste Rules sheet."),
        spec("rules edit", "<rule>", 1...1, ["name", "notes", "action", "priority", "enabled"], .change, file: true, needsFile: false,
             "Change a rule, or replace what it matches with a short form rule."),
        spec("rules enable", "<rule>", 1...1, [], .change, "Turn a rule on."),
        spec("rules disable", "<rule>", 1...1, [], .change, "Turn a rule off."),
        spec("rules delete", "<rule>", 1...1, [], .change, "Delete a rule."),
        spec("rules move", "<rule>", 1...1, ["group", "before"], .change, "Move a rule to another group or before another rule."),
        spec("rules import", "", 0...0, [], .change, file: true, "Merge an exported rules file. Never replaces what is there."),
        spec("group list", .read, "List rule groups."),
        spec("group add", "<name>", 1...1, ["color"], .change, "Add a rule group."),
        spec("group rename", "<name> <new name>", 2...2, [], .change, "Rename a rule group."),
        spec("group delete", "<name>", 1...1, [], .change, "Delete a rule group and its rules."),
        spec("tag list", "", 0...0, [], .read, "Tags of application groups, with how many groups and rules use them."),
        spec("tag set", "<application group>", 1...1, ["tags", "category"], .change, "Set the tags (comma separated) and category of an application group."),
        spec("appgroup list", "", 0...0, [], .read, "List application groups."),
        spec("appgroup show", "<name>", 1...1, [], .read, "Members and tags of an application group."),
        spec("appgroup add", "<name>", 1...1, ["apps"], .change, "Add an application group, with recorded applications (comma separated)."),
        spec("appgroup delete", "<name>", 1...1, [], .change, "Delete an application group nothing uses."),
        spec("appgroup add-app", "<name> <application>", 2...2, [], .change, "Add a recorded application."),
        spec("appgroup remove-app", "<name> <application>", 2...2, [], .change, "Remove an application."),
        spec("hostgroup list", "", 0...0, [], .read, "List host groups and own applications."),
        spec("hostgroup show", "<name>", 1...1, [], .read, "Entries and ports of a host group."),
        spec("hostgroup add", "<name>", 1...1, ["kind", "entries", "ports"], .change,
             "Add one. Kind is group, host, network, range or application (own application)."),
        spec("hostgroup set", "<name>", 1...1, ["entries", "ports"], .change, "Replace entries or ports (comma separated)."),
        spec("hostgroup delete", "<name>", 1...1, [], .change, "Delete one no rule uses."),
        spec("portgroup list", "", 0...0, [], .read, "List port groups."),
        spec("portgroup show", "<name>", 1...1, [], .read, "Entries of a port group."),
        spec("portgroup add", "<name>", 1...1, ["entries"], .change, "Add a port group, entries comma separated."),
        spec("portgroup set", "<name>", 1...1, ["entries"], .change, "Replace the entries."),
        spec("portgroup delete", "<name>", 1...1, [], .change, "Delete one no rule uses."),
        spec("schedule list", "", 0...0, [], .read, "List schedules."),
        spec("schedule add", "<name>", 1...1, ["days", "windows"], .change, "Add a schedule: days mon,tue,... and windows 08:00-17:00,22:00-06:00."),
        spec("schedule set", "<name>", 1...1, ["days", "windows"], .change, "Replace the days or the windows."),
        spec("schedule delete", "<name>", 1...1, [], .change, "Delete a schedule nothing else uses."),
        spec("profile list", "", 0...0, [], .read, "List profiles; the active one is marked."),
        spec("profile show", "<name>", 1...1, [], .read, "One profile."),
        spec("blocklist list", "", 0...0, [], .read, "List blocklists."),
        spec("blocklist on", "<name>", 1...1, [], .change, "Turn a blocklist on."),
        spec("blocklist off", "<name>", 1...1, [], .change, "Turn a blocklist off."),
        spec("blocklist update", "[name]", 0...1, [], .change, "Download subscribed lists now."),
        spec("service list", "", 0...0, [], .read, "Internet services eNGF can block, and whether they are blocked."),
        spec("service block", "<service>", 1...1, [], .change, "Block a service."),
        spec("service unblock", "<service>", 1...1, [], .change, "Remove the rules that block a service."),
        spec("mode show", "", 0...0, [], .read, "The mode, lockdown and pause."),
        spec("mode set", "<ask|allow|deny>", 1...1, [], .change, "Set the mode for connections no rule decides."),
        spec("lockdown", "<on|off>", 1...1, [], .change, "Switch lockdown. Turning it on is always allowed."),
        spec("risky show", "", 0...0, [], .read, "A risky change waiting to be kept: what it is and the seconds left."),
        spec("risky keep", "", 0...0, [], .change, "Keep the risky change, so it is not put back. Allowed while settings are locked."),
        spec("risky revert", "", 0...0, [], .change, "Put the risky change back now."),
        spec("pause", "<duration>", 1...1, [], .change, "Allow everything for 1m to 24h, such as 30m or 2h."),
        spec("resume", "", 0...0, [], .change, "End a pause."),
        spec("detection list", "", 0...0, [], .read, "Detection kinds with their policy."),
        spec("detection set", "<kind>", 1...1, ["enabled", "priority", "block", "notify", "webhook", "capture"], .change,
             "Set a policy. priority is info, warning, critical or default; block is none, day or forever."),
        spec("incident list", "", 0...0, [], .history, "Incidents built from findings."),
        spec("alerts list", "", 0...0, [], .history, "Findings."),
        spec("alerts pending", "", 0...0, [], .history, "Connections waiting for an answer."),
        spec("alerts answer", "<id> <allow|deny>", 2...2, ["for", "scope"], .change,
             "Answer a waiting connection. for is once, 5m, 1h, 24h, 1w, forever and so on; scope is host, domain or any."),
        spec("log query", "", 0...0, ["action", "text", "app", "host", "address", "port", "protocol", "direction", "country", "interface",
                                      "reason", "since", "limit", "format"], .history,
             "Query the log with the criteria of the Logs screen. format is csv or json."),
        spec("explain", "[log entry id]", 0...1, ["app", "host", "port", "proto"], .history, flags: ["last-denied", "last"],
             "Why a connection was allowed or blocked, and what to change: the newest blocked one, the newest, a log entry, or a what-if with --host and --app."),
        spec("traffic summary", "", 0...0, ["range", "app"], .history, "Traffic totals, top applications and destinations."),
        spec("ai inventory", "", 0...0, [], .history, "AI agents, their MCP servers and providers, and the rules that apply. --json gives the whole document."),
        spec("dns show", "", 0...0, [], .read, "DNS protection settings."),
        spec("settings get", "[key]", 0...1, [], .read, "One setting, or all of the allowed ones."),
    ]

    public static func spec(startingWith words: [String]) -> ControlCommandSpec? {
        specs.filter { words.starts(with: $0.path) }.max { $0.path.count < $1.path.count }
    }

    public static func spec(exactly path: [String]) -> ControlCommandSpec? { specs.first { $0.path == path } }

    public static var usage: String { specs.map(\.usage).joined(separator: "\n") }
}

public enum ControlExit {
    public static let success: Int32 = 0
    public static let failed: Int32 = 1
    public static let usage: Int32 = 64
    public static let notFound: Int32 = 66
    public static let unavailable: Int32 = 69
    public static let refused: Int32 = 77
}
