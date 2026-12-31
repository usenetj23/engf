import ENGFRust
import Foundation

public struct ControlCaller: Sendable {
    public let programs: [String]
    public let isConnected: @Sendable () -> Bool

    public init(programs: [String], isConnected: @escaping @Sendable () -> Bool) {
        self.programs = programs; self.isConnected = isConnected
    }
}

public enum ControlApproval {
    public static let clientSeconds = 90

    public static func line(_ text: String, limit: Int = 160, marksHidden: Bool = false) -> String {
        text.throughLibrary { engf_plain_line($0, $1, max(0, limit), marksHidden, $2, $3) }
    }
}

public enum ControlAnswer: UInt8, Sendable {
    case approved = 1, refused
    case notByHand
    case timedOut, screenLocked, callerGone

    public var notice: ControlNotice { ControlNotice(rawValue) }
}

public struct ControlNotice: Error, Equatable, Sendable {
    public let message: String
    public let exit: Int32

    public static var changed: ControlNotice { ControlNotice(9) }

    fileprivate init(_ code: UInt8, seconds: UInt32 = 0) {
        var answer = ControlLibrary.notice.ask { $0.number(code); $0.number(seconds) }
        let isRefused = answer?.flag() ?? true
        message = answer?.text() ?? "Nothing was changed."
        exit = isRefused ? ControlExit.refused : ControlExit.tryLater
    }
}

public final class ControlDesk {
    public struct Now {
        let plain: EngfDeskNow
        public init(time: TimeInterval, isScreenThere: Bool, isConnected: Bool = true) {
            plain = EngfDeskNow(time: time, is_screen_there: isScreenThere, is_connected: isConnected)
        }
    }

    private let desk: OpaquePointer

    public init(own: String? = Bundle.main.executablePath) {
        let path = own.map { Array($0.utf8) }
        desk = path.map { $0.withUnsafeBufferPointer { engf_desk_new($0.baseAddress, $0.count) } } ?? engf_desk_new(nil, 0)
    }

    deinit { engf_desk_free(desk) }

    public func obstacle(for programs: [String], _ now: Now) -> ControlNotice? { Self.notice(open(programs, now, looksOnly: true)) }

    public func open(for programs: [String], _ now: Now) -> Result<UInt64, ControlNotice> {
        let opened = open(programs, now, looksOnly: false)
        return Self.notice(opened).map { .failure($0) } ?? .success(opened.ticket)
    }

    private func open(_ programs: [String], _ now: Now, looksOnly: Bool) -> EngfDeskOpening {
        Self.wire(programs).read { engf_desk_open(desk, looksOnly, now.plain, $0, $1) }
    }

    private static func notice(_ opened: EngfDeskOpening) -> ControlNotice? {
        opened.obstacle == 0 ? nil : ControlNotice(opened.obstacle, seconds: opened.seconds)
    }

    public func ending(_ ticket: UInt64, _ now: Now) -> ControlAnswer? {
        let code = engf_desk_ending(desk, ticket, now.plain)
        return code == 0 ? nil : ControlAnswer(rawValue: code) ?? .refused
    }

    public func answer(_ ticket: UInt64, _ answer: ControlAnswer, mayAct: Bool = true, _ now: Now) -> ControlAnswer {
        ControlAnswer(rawValue: engf_desk_answer(desk, ticket, answer.rawValue, mayAct, now.plain)) ?? .refused
    }

    public func takes(_ ticket: UInt64, isSame: Bool) -> Bool { engf_desk_takes(desk, ticket, isSame) }

    public func close(_ ticket: UInt64) { engf_desk_close(desk, ticket) }

    public func secondsToLookup(at now: TimeInterval, for programs: [String]) -> Int {
        Self.wire(programs).read { Int(engf_desk_lookup(desk, false, now, $0, $1)) }
    }

    public func stalled(at now: TimeInterval, from programs: [String]) { _ = Self.wire(programs).read { engf_desk_lookup(desk, true, now, $0, $1) } }

    private static func wire(_ programs: [String]) -> RuleWire { .written { $0.list(programs) { $0.exactText($1) } } }
}

public final class ControlLookups {
    public enum Event: UInt8 { case finished, ranOut, gaveUp }

    public static let maximumStuck = engf_lookups_stuck(nil, true)
    public static let runningSeconds = engf_lookups_seconds(false), waitingSeconds = engf_lookups_seconds(true)

    private let queue = engf_lookups_new()

    public init() {}
    deinit { engf_lookups_free(queue) }

    public var stuck: Int { engf_lookups_stuck(queue, false) }

    public func add() -> UInt64? {
        let lookup = engf_lookups_add(queue)
        return lookup == 0 ? nil : lookup
    }

    public func note(_ event: Event, _ lookup: UInt64) -> Bool { engf_lookups_note(queue, event.rawValue, lookup) }

    public func turn() -> (lookup: UInt64, isRefused: Bool)? {
        var isRefused = false
        let lookup = engf_lookups_turn(queue, &isRefused)
        return lookup == 0 ? nil : (lookup, isRefused)
    }
}

public extension ControlRequest {
    var mayBeAsked: Bool {
        switch command {
        case .profileUse, .groupOn, .groupOff, .settingsSet: true
        case .operation: call.flatMap { ControlCatalog.spec(exactly: $0.path) }?.access == .change
        case .mcp: changesThroughMCP
        case .status, .rulesList, .rulesExport, .alertsList, .verifyAudit, .block, .profilesList, .groupsList, .log, .backup,
             .settingsList, .captureApplication, .captureAddress, .captureStop, .restore: false
        }
    }
}
