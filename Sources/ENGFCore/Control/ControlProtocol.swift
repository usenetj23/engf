import ENGFRust
import Foundation

public struct ControlRequest: Codable, Equatable, Sendable {
    public enum Command: String, Codable, Sendable { case status, rulesList, rulesExport, alertsList, verifyAudit, block
        case profilesList, profileUse, groupsList, groupOn, groupOff, log, backup
        case settingsList, settingsSet, captureApplication, captureAddress, captureStop, restore
        case operation
        case mcp }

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
    public init(command: Command, target: String? = nil, ttl: Int? = nil, count: Int? = nil, value: String? = nil,
                after: Int64? = nil, call: ControlCall? = nil, payload: String? = nil) {
        self.command = command; self.target = target; self.ttl = ttl; self.count = count; self.value = value; self.after = after
        self.call = call; self.payload = payload
    }

    static func read(_ arguments: [String]) -> Result<ControlRequest, ControlCall.Problem> {
        ControlLibrary.request.judge { $0.list(arguments) { $0.exactText($1) } }.flatMap { answer in
            var answer = answer
            return ControlRequest(&answer).map(Result.success) ?? .failure(.unknown)
        }
    }

    public init?(arguments: [String]) {
        guard case .success(let request) = Self.read(arguments) else { return nil }
        self = request
    }

    private init?(_ wire: inout WireReader) {
        guard let command = wire.text().flatMap(Command.init), let target = wire.optionalText(), let ttl = wire.optional({ $0.number(Int64.self) }),
              let count = wire.optional({ $0.number(Int64.self) }), let value = wire.optionalText(), let isStream = wire.flag(),
              let call = wire.optional({ ControlCall(&$0) }) else { return nil }
        self.init(command: command, target: target, ttl: ttl.map(Int.init), count: count.map(Int.init), value: value, after: isStream ? LogStream.start : nil, call: call)
        if command == .restore { self.target = target.map { URL(fileURLWithPath: $0).standardizedFileURL.path } }
    }

    public static func isBlockable(_ target: String) -> Bool {
        var target = target
        return target.withUTF8 { engf_is_blockable($0.baseAddress, $0.count) }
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
