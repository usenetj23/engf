import AppKit
import ENGFCore

struct ControlQuestion: Equatable, Sendable {
    var change: String
    var details: [String]
    var origin = ControlOrigin.commandLine
}

enum ControlOrigin: String, Sendable {
    case commandLine = "command line", aiApp = "AI app"
}

typealias ControlQuestionAsker = @MainActor (ControlQuestion, _ caller: [String], _ mayAct: @escaping @MainActor (_ isByHand: Bool) -> Bool,
                                             _ ending: @escaping @MainActor () -> ControlAnswer?) async -> ControlAnswer
typealias ControlRestoreAsker = @MainActor (SettingsBackup, _ changes: [String], _ mayAct: @escaping @MainActor (_ isByHand: Bool) -> Bool,
                                            _ ending: @escaping @MainActor () -> ControlAnswer?) async -> ControlAnswer

extension AppModel {
    func controlApproval(of request: ControlRequest, short: [Rule]?, from caller: ControlCaller?, by origin: ControlOrigin = .commandLine,
                         refusal: () -> ControlResponse?) async throws -> ControlResponse? {
        let isAI = origin == .aiApp
        guard isAI || settings.commandLineAsksFirst, let question = try isAI ? controlMCPQuestion(request, short: short) : controlQuestion(request, short: short)
        else { return nil }
        guard let ask = askControlQuestion else { return Self.controlReply(controlQuestionObstacle(from: caller) ?? Self.controlFailure(ControlAnswer.refused.notice)) }
        let ticket: UInt64
        switch controlDesk.open(for: caller?.programs ?? [], controlNow(caller)) {
        case .success(let opened): ticket = opened
        case .failure(let notice): return Self.controlReply(Self.controlFailure(notice))
        }
        defer { controlDesk.close(ticket) }
        let before = ControlState(self)
        let ending = controlQuestionEnding(ticket, caller)
        let given = await Localization.$taskLanguage.withValue(nil) {
            await ask(question, caller?.programs ?? [], { [inputGuard] isByHand in isAI ? isByHand : inputGuard.allows(pressByHand: isByHand) }, ending)
        }
        let answer = controlDesk.answer(ticket, given, controlNow(caller))
        let words = request.call.map { ($0.path + [$0.auditDetail(file: request.payload?.utf8.count)]).joined(separator: " ") }
            ?? [request.command.rawValue, request.target, request.value].compactMap(\.self).joined(separator: " ")
        auditControlAnswer(answer, to: words, by: origin)
        guard answer == .approved else { return Self.controlReply(Self.controlFailure(answer.notice)) }
        if let refusal = refusal() { return refusal }
        let isSame = try ControlState(self) == before && (isAI ? controlMCPQuestion(request, short: short) : controlQuestion(request, short: short)) == question
        return controlDesk.takes(ticket, isSame: isSame) ? nil : Self.controlReply(Self.controlFailure(.changed))
    }

    func controlNow(_ caller: ControlCaller?) -> ControlDesk.Now {
        .init(time: controlUptime(), isScreenThere: isScreenAvailable(), isConnected: caller?.isConnected() ?? true)
    }

    func controlQuestionEnding(_ ticket: UInt64, _ caller: ControlCaller?) -> @MainActor () -> ControlAnswer? {
        { [weak self] in
            guard let self else { return .screenLocked }
            return controlDesk.ending(ticket, controlNow(caller))
        }
    }

    func auditControlAnswer(_ answer: ControlAnswer, to words: String, by origin: ControlOrigin = .commandLine) {
        auditLog?.append("\(origin.rawValue) question", "\(answer): \(ControlApproval.line(words, limit: 300, marksHidden: true))")
    }

    func auditControl(_ event: String, _ detail: String, by origin: ControlOrigin = .commandLine) {
        auditLog?.append("\(origin.rawValue) \(event)", ControlApproval.line(detail, limit: 2_048, marksHidden: true))
    }

    func controlQuestionObstacle(from caller: ControlCaller?) -> ControlFailure? {
        controlDesk.obstacle(for: caller?.programs ?? [], controlNow(caller)).map(Self.controlFailure)
    }

    static func controlFailure(_ notice: ControlNotice) -> ControlFailure { ControlFailure(message: notice.message, exit: notice.exit) }

    func controlQuestion(_ request: ControlRequest, short: [Rule]?) throws -> ControlQuestion? {
        try Localization.$taskLanguage.withValue(nil) {
            guard var question = try controlLoosening(request, short: short) else { return nil }
            question.details = try Self.controlFitting { room in
                try ControlRoom.$denies.withValue(room) { try controlLoosening(request, short: short)?.details ?? [] }
            }
            return question
        }
    }

    static func controlFitting(_ lines: (_ denies: Int) throws -> [String]) throws -> [String] {
        var best = try controlLines(lines(0))
        var fits = 0, tooMany = ControlQuestionAlert.shownRows + 1
        while tooMany - fits > 1 {
            let next = (fits + tooMany) / 2
            if let more = try? controlLines(lines(next)) { (best, fits) = (more, next) } else { tooMany = next }
        }
        return best
    }

    static let controlQuestionLength = 10_000

    static func controlLines(_ details: [String]) throws -> [String] {
        let lines = details.map { ControlApproval.line($0, limit: controlQuestionLength, marksHidden: true) }.filter { !$0.isEmpty }
        guard lines.count <= ControlQuestionAlert.shownRows, lines.reduce(0, { $0 + $1.unicodeScalars.count }) <= controlQuestionLength,
              ControlQuestionAlert.rows(of: lines) <= ControlQuestionAlert.shownRows else {
            throw ControlFailure(message: "This change is too large to show in one question, so engfctl may not make it. Make it in the eNGF window.",
                                 exit: ControlExit.refused)
        }
        return lines
    }
}

struct ControlState: Equatable {
    private struct List: Equatable {
        var id: UUID, name: String, status: BlocklistStatus, scope: BlocklistScope, answer: BlocklistDNSAnswer?, updatedAt: Date, machineID: String?
    }

    private let rules: [Rule], groups: [RuleGroup], profiles: [Profile], activeProfileID: UUID?
    private let appGroups: [AppGroup], hostGroups: [HostGroup], portGroups: [PortGroup], schedules: [Schedule]
    private let separators: [RuleSeparator], order: [UUID]?, lists: [List]
    private let settings: AppSettings, policies: [String: DetectionPolicy]
    private let mode: OperatingMode, lockdown: Bool, filterEnabled: Bool, monitorOnly: Bool, pause: FilterPause?, risky: UUID?

    @MainActor init(_ model: AppModel) {
        rules = model.rules.map { rule in
            var kept = rule
            kept.matchCount = 0
            kept.lastMatchedAt = nil
            return kept
        }
        groups = model.groups; profiles = model.profiles; activeProfileID = model.activeProfileID
        appGroups = model.appGroups; hostGroups = model.hostGroups; portGroups = model.portGroups; schedules = model.schedules
        separators = model.ruleSeparators; order = model.evaluationOrder
        lists = model.blocklists.map {
            List(id: $0.id, name: $0.name, status: $0.status, scope: $0.scope, answer: $0.dnsAnswer, updatedAt: $0.updatedAt, machineID: $0.machineID)
        }
        settings = model.settings; policies = model.detectionPolicies
        mode = model.mode; lockdown = model.lockdown; filterEnabled = model.filterEnabled; monitorOnly = model.monitorOnly
        pause = model.pause; risky = model.revertWindow?.id
    }
}

enum ScreenAvailability {
    static func current() -> Bool {
        guard let session = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        return session["CGSSessionScreenIsLocked"] as? Bool != true && session[kCGSessionOnConsoleKey as String] as? Bool == true
            && CGDisplayIsAsleep(CGMainDisplayID()) == 0
    }
}
