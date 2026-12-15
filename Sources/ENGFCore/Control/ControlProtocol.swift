import Foundation

public struct ControlRequest: Codable, Equatable, Sendable {
    public enum Command: String, Codable, Sendable { case status, rulesList, rulesExport, alertsList, verifyAudit, block
        case profilesList, profileUse, groupsList, groupOn, groupOff, log, backup
        case settingsList, settingsSet, captureApplication, captureAddress, captureStop, restore
        case operation }

    public var command: Command
    public var target: String?
    public var ttl: Int?
    public var count: Int?
    public var value: String?
    public var after: Int64?
    public var call: ControlCall?
    public var payload: String?

    public static let followInterval: TimeInterval = 1
    public static let defaultLogEntries = 1_000
    public static let maximumLogEntries = 50_000
    public static let maximumTTL = 30 * 86_400
    public static let usage = """
    usage: engfctl status
           engfctl rules list | rules export
           engfctl alerts list
           engfctl block <host or address> --ttl <number>m|h|d
           engfctl verify-audit
           engfctl profile list | profile use <name>
           engfctl group list | group on <name> | group off <name>
           engfctl log [number of entries] | log stream
           engfctl capture app <name> | capture address <address> [seconds]
           engfctl capture stop
           engfctl settings | settings set <name> <value>
           engfctl backup > file.json | restore <file.json>
    and more, listed with --json support in docs/ENGFCTL.md:
    """ + "\n" + ControlCatalog.usage

    public init(command: Command, target: String? = nil, ttl: Int? = nil, count: Int? = nil, value: String? = nil,
                after: Int64? = nil, call: ControlCall? = nil, payload: String? = nil) {
        self.command = command; self.target = target; self.ttl = ttl; self.count = count; self.value = value; self.after = after
        self.call = call; self.payload = payload
    }

    public init?(arguments: [String]) {
        switch arguments.first {
        case "status" where arguments.count == 1: self.init(command: .status)
        case "verify-audit" where arguments.count == 1: self.init(command: .verifyAudit)
        case "rules" where arguments == ["rules", "list"]: self.init(command: .rulesList)
        case "rules" where arguments == ["rules", "export"]: self.init(command: .rulesExport)
        case "alerts" where arguments == ["alerts", "list"]: self.init(command: .alertsList)
        case "block" where arguments.count == 4 && arguments[2] == "--ttl":
            guard Self.isBlockable(arguments[1]), let ttl = Self.seconds(arguments[3]) else { return nil }
            self.init(command: .block, target: arguments[1], ttl: ttl)
        case "profile" where arguments == ["profile", "list"]: self.init(command: .profilesList)
        case "profile" where arguments.count == 3 && arguments[1] == "use": self.init(command: .profileUse, target: arguments[2])
        case "group" where arguments == ["group", "list"]: self.init(command: .groupsList)
        case "group" where arguments.count == 3 && arguments[1] == "on": self.init(command: .groupOn, target: arguments[2])
        case "group" where arguments.count == 3 && arguments[1] == "off": self.init(command: .groupOff, target: arguments[2])
        case "log" where arguments == ["log", "stream"]: self.init(command: .log, after: LogStream.start)
        case "log" where arguments.count == 1: self.init(command: .log)
        case "log" where arguments.count == 2 && arguments[1] != "query":
            guard let count = Int(arguments[1]), count > 0, count <= Self.maximumLogEntries else { return nil }
            self.init(command: .log, count: count)
        case "backup" where arguments.count == 1: self.init(command: .backup)
        case "settings" where arguments.count == 1: self.init(command: .settingsList)
        case "settings" where arguments.count == 4 && arguments[1] == "set":
            self.init(command: .settingsSet, target: arguments[2], value: arguments[3])
        case "capture" where arguments == ["capture", "stop"]: self.init(command: .captureStop)
        case "capture" where (3...4).contains(arguments.count) && ["app", "address"].contains(arguments[1]):
            guard let seconds = arguments.count == 3 ? LiveCapture.durationSeconds : Int(arguments[3]),
                  (1...CaptureSpec.maximumSeconds).contains(seconds) else { return nil }
            self.init(command: arguments[1] == "app" ? .captureApplication : .captureAddress, target: arguments[2], ttl: seconds)
        case "restore" where arguments.count == 2:
            self.init(command: .restore, target: URL(fileURLWithPath: arguments[1]).standardizedFileURL.path)
        default:
            guard case .success(let call) = ControlCall.parse(arguments) else { return nil }
            self.init(command: .operation, call: call)
        }
    }

    public static func isBlockable(_ target: String) -> Bool {
        IPAddress(target) != nil || (DomainName.isValid(target) && target.contains("."))
    }

    private static func seconds(_ text: String) -> Int? {
        guard let last = text.last, "mhd".contains(last) else { return nil }
        return ControlValues.seconds(text, maximum: maximumTTL)
    }
}

public struct ControlResponse: Codable, Equatable, Sendable {
    public var ok: Bool
    public var output: String
    public var cursor: Int64?
    public var exit: Int32?

    public init(ok: Bool, output: String, cursor: Int64? = nil, exit: Int32? = nil) {
        self.ok = ok; self.output = output; self.cursor = cursor; self.exit = exit
    }
}
