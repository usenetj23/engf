import ENGFRust
import Foundation

public struct LaunchItemLedger: Sendable, Hashable {
    public static let capacity = 2_000
    public private(set) var known: [String: String] = [:]

    public init() {}

    init(known: [String: String]) { self.known = known }

    public mutating func record(_ notice: SystemNotice) -> Bool {
        let judged = FindingCore.ask(.launchItem) {
            $0.optionalText(known[notice.name]); $0.text(notice.path ?? ""); $0.optionalText(notice.insertedLibraries); $0.flag(notice.isEnvironmentUnreadable == true)
        }
        guard var judged else { return true }
        let isNew = judged.flag()
        if let program = judged.optional({ $0.text() }) {
            if known.count >= Self.capacity, known[notice.name] == nil { known.removeAll() }
            known[notice.name] = program
        }
        return isNew
    }
}

public final class FailedLoginTally {
    private let logins = engf_logins_new()

    public init() {}

    deinit { engf_logins_free(logins) }

    public func record(_ notice: SystemNotice) -> Int {
        let address = RuleWire.composed(notice.address ?? "")
        return Int(clamping: engf_logins_record(logins, address, address.count, notice.at.timeIntervalSinceReferenceDate, Int64(clamping: notice.count)))
    }
}

public enum SystemNoticeFindings {
    public static func finding(for notice: SystemNotice, program: String?, failures: Int = 0) -> SecurityAlert? {
        let who = program ?? notice.name
        let severity = severity(of: notice, failures: failures)
        let by = notice.addedBy.map { " " + stored("Added by \(($0 as NSString).lastPathComponent).") } ?? ""
        switch notice.kind {
        case .launchItem:
            let starts = notice.path.map { path in
                " " + (notice.teamID.map { stored("It starts \(path), signed by team \($0).") } ?? stored("It starts \(path)."))
            } ?? ""
            let unreadable = notice.isEnvironmentUnreadable == true
            let inserts = notice.insertedLibraries.map { " " + stored("Its \(LaunchItemEnvironment.variable) loads \($0) into the program.") }
                ?? (unreadable ? " " + stored("Its property list could not be read, so the libraries it loads into the program are not known.") : "")
            return alert(.launchItem, severity,
                         stored("\(who) was set to start by itself (\((notice.name as NSString).lastPathComponent)).") + starts + inserts + by,
                         entity: notice.name, program: who, notice)
        case .remoteLogin, .screenSharing:
            return login(notice, severity, failures: failures)
        case .malware:
            return alert(.malwareFound, severity, notice.path.map { stored("XProtect found \(notice.name) in \($0).") } ?? stored("XProtect found \(notice.name)."),
                         entity: notice.path ?? notice.name, program: program, notice)
        case .gatekeeperOverride:
            return alert(.gatekeeperOverridden, severity,
                         notice.teamID.map { stored("\(who) was opened although Gatekeeper had stopped it, signed by team \($0).") }
                             ?? stored("\(who) was opened although Gatekeeper had stopped it."),
                         entity: notice.path ?? notice.name, program: program, notice)
        case .signatureInvalid:
            return alert(.signatureInvalidated, severity, stored("The signature of \(who) stopped being valid while it ran: its code in memory changed."),
                         entity: notice.path ?? notice.name, program: program, notice)
        case .permission:
            let permission = WatchedPermission(rawValue: notice.name)?.title ?? notice.name
            let subject = program ?? notice.signingID ?? notice.path ?? stored("A program")
            return alert(.permissionGranted, severity,
                         notice.isManaged ? stored("\(subject) was given \(permission) without you being asked.") : stored("\(subject) was given \(permission)."),
                         entity: "\(notice.signingID ?? notice.path ?? subject) \(permission)", program: subject, notice)
        case .profile:
            return alert(.profileAdded, severity,
                         (notice.succeeded ? stored("The configuration profile \"\(notice.name)\" was installed.")
                             : stored("The configuration profile \"\(notice.name)\" was updated.")) + by,
                         entity: notice.signingID ?? notice.name, program: nil, notice)
        }
    }

    static func severity(of notice: SystemNotice, failures: Int) -> AlertSeverity {
        let answer = FindingCore.ask(.notice) {
            $0.byte(UInt8(SystemNotice.Kind.allCases.firstIndex(of: notice.kind) ?? 0))
            $0.flag(notice.isManaged); $0.flag(notice.insertedLibraries != nil || notice.isEnvironmentUnreadable == true); $0.flag(notice.succeeded)
            $0.optionalText(notice.address); $0.number(Int64(failures))
        }
        guard var answer else { return .critical }
        return AlertSeverity(wireCode: answer.number(UInt8.self))
    }

    private static func login(_ notice: SystemNotice, _ severity: AlertSeverity, failures: Int) -> SecurityAlert? {
        let service = notice.kind == .remoteLogin ? stored("Remote Login (SSH)") : stored("Screen Sharing")
        let program = notice.kind == .remoteLogin ? "sshd" : "screensharingd"
        let entity = notice.address ?? program
        guard notice.succeeded else {
            let message = switch (failures, notice.address) {
            case (1, let address?): stored("A failed login to \(service) from \(address).")
            case (1, nil): stored("A failed login to \(service) from an address macOS does not name.")
            case (_, let address?): stored("\(String(failures)) failed logins to \(service) from \(address).")
            case (_, nil): stored("\(String(failures)) failed logins to \(service) from an address macOS does not name.")
            }
            return alert(.remoteLogin, severity, message,
                         entity: entity, program: program, notice)
        }
        let message = switch (notice.user, notice.address) {
        case (let user?, let address?): stored("\(user) logged in through \(service) from \(address).")
        case (let user?, nil): stored("\(user) logged in through \(service) from an address macOS does not name.")
        case (nil, let address?): stored("Someone logged in through \(service) from \(address).")
        case (nil, nil): stored("Someone logged in through \(service) from an address macOS does not name.")
        }
        return alert(.remoteLogin, severity, message,
                     entity: entity, program: program, notice)
    }

    private static func alert(_ kind: SecurityAlertKind, _ severity: AlertSeverity, _ message: String, entity: String, program: String?,
                              _ notice: SystemNotice) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: severity, message: message, entity: entity, appNames: program.map { [$0] } ?? [],
                      occurredAt: notice.at)
    }

    public static func finding(for event: SecretReadEvent, program: String) -> SecurityAlert {
        let act = switch (event.isTaken ?? false, event.denied) {
        case (false, false): stored("\(program) read \(event.subject) (\(event.path)).")
        case (false, true): stored("\(program) tried to read \(event.subject) (\(event.path)).")
        case (true, false): stored("\(program) copied, moved or replaced \(event.subject) (\(event.path)).")
        case (true, true): stored("\(program) tried to copy, move or replace \(event.subject) (\(event.path)).")
        }
        let more = [event.denied ? stored("eNGF denied it.") : nil, event.place.flatMap { $0 == event.path ? nil : stored("Project: \($0).") },
                    event.startedBy.map { stored("It was started by \(($0 as NSString).lastPathComponent).") }]
        return SecurityAlert(kind: .secretRead, severity: .warning, message: ([act] + more.compactMap(\.self)).joined(separator: " "),
                      entity: event.place.map { "\(event.process.path) \($0)" } ?? event.process.path, appNames: [program], occurredAt: event.at)
    }

    public static func finding(for found: SuspectConnection) -> SecurityAlert {
        let app = found.connection.app.name, host = found.connection.endpoint.displayHost
        let reader = (found.suspect.program as NSString).lastPathComponent, subject = found.suspect.subject ?? stored("secrets of another program")
        return SecurityAlert(kind: .secretReadThenConnected, severity: .critical,
                             message: stored("\(reader) read \(subject), then \(app) connected to \(host), which it had not used before."),
                             entity: host, appNames: [app], occurredAt: found.connection.firstSeen)
    }

    public static func finding(for event: AutostartEvent, program: String) -> SecurityAlert {
        let starter = event.startedBy.map { " " + stored("It was started by \(($0 as NSString).lastPathComponent).") } ?? ""
        let file = (event.path as NSString).lastPathComponent
        let what = switch event.place {
        case .shellStartup: stored("\(program) changed the shell startup file \(event.path).")
        case .cronTable: stored("\(program) changed the cron table \(event.path).")
        case .loginHook: stored("\(program) set the login hook of macOS (\(file)).")
        case .logoutHook: stored("\(program) set the logout hook of macOS (\(file)).")
        }
        return SecurityAlert(kind: .autostartChanged, severity: event.bySystemDaemon == true ? .info : .warning, message: what + starter,
                             entity: event.place == .shellStartup || event.place == .cronTable ? event.path : "\(event.path) \(event.place.rawValue)",
                             appNames: [program], occurredAt: event.at)
    }

    public static func finding(for event: EncryptionEvent, program: String) -> SecurityAlert {
        let folder = (event.path as NSString).deletingLastPathComponent
        return SecurityAlert(kind: .filesEncrypted, severity: .critical,
                             message: stored("\(program) replaced \(String(event.files)) files with data that looks encrypted, the last one in \(folder).") + " "
                                 + (event.isPaused ? stored("eNGF paused it: let it go on or end it.") : stored("eNGF did not stop it.")),
                             entity: entity(of: event), appNames: [program], occurredAt: event.at)
    }

    public static func entity(of event: EncryptionEvent) -> String { "\(event.process.path) \(event.process.pid ?? 0).\(event.pidVersion)" }

    public static func finding(for event: TellingLaunchEvent, program: String) -> SecurityAlert {
        let tool = (event.launch.tool as NSString).lastPathComponent, starter = (event.startedBy as NSString).lastPathComponent
        let who = event.isLaunchItem ? stored("A launch item") : program
        let message = switch (event.launch, event.responsible == nil) {
        case (.passwordDialog, true): stored("\(who) asked for a password in a window of its own, through \(tool).")
        case (.passwordDialog, false): stored("\(who) asked for a password in a window of its own, through \(starter) and \(tool).")
        case (.gatekeeperOff, true): stored("\(who) asked macOS to turn Gatekeeper off, through \(tool).")
        case (.gatekeeperOff, false): stored("\(who) asked macOS to turn Gatekeeper off, through \(starter) and \(tool).")
        case (.remoteLoginOn, true): stored("\(who) asked macOS to turn Remote Login (SSH) on, through \(tool).")
        case (.remoteLoginOn, false): stored("\(who) asked macOS to turn Remote Login (SSH) on, through \(starter) and \(tool).")
        case (.passwordTried, true): stored("\(who) tried the password of an account, through \(tool).")
        case (.passwordTried, false): stored("\(who) tried the password of an account, through \(starter) and \(tool).")
        }
        return SecurityAlert(kind: .tellingLaunch, severity: .warning, message: message,
                             entity: "\(event.launch.rawValue) \(event.program)", appNames: event.isLaunchItem ? [] : [program], occurredAt: event.at)
    }

    public static func finding(for denial: LaunchDenial, program: String) -> SecurityAlert {
        let starter = denial.startedBy.map { " " + stored("\(($0 as NSString).lastPathComponent) tried to start it.") } ?? ""
        return SecurityAlert(kind: .launchStopped, severity: .info, message: stored("eNGF did not open \(program).") + starter, entity: denial.path,
                             appNames: [program], occurredAt: denial.at)
    }

    public static func finding(for question: LaunchQuestion, origin: DownloadOrigin?, ranBefore: Bool = false) -> SecurityAlert {
        let starter = question.startedBy.map { " " + stored("\(($0 as NSString).lastPathComponent) started it.") } ?? ""
        let day = origin?.date?.formatted(.dateTime.day().month(.abbreviated).year().locale(Locale(identifier: "en_US")))
        let downloaded = switch (origin?.agent, day) {
        case (let agent?, let day?): " " + stored("It was downloaded with \(agent), \(day).")
        case (let agent?, nil): " " + stored("It was downloaded with \(agent).")
        case (nil, let day?): " " + stored("It was downloaded \(day).")
        case (nil, nil) where origin != nil: " " + stored("It was downloaded.")
        case (nil, nil) where question.isUnread: " " + stored("eNGF did not read whether it was downloaded (a network volume, or no time to read it).")
        case (nil, nil): ""
        }
        let interpreter = question.interpreter.map { ($0 as NSString).lastPathComponent }
        let before = ranBefore && !question.allowedWithoutApp ? " " + stored("It had started before, while eNGF was not running.") : ""
        let message = launchSentence(question, interpreter: interpreter) + before + downloaded + starter
        return SecurityAlert(kind: .launchAsked, severity: .warning, message: message, entity: "\(question.path) \(question.content ?? "")",
                             appNames: [question.name], occurredAt: question.at)
    }

    private static func launchSentence(_ question: LaunchQuestion, interpreter: String?) -> String {
        let name = question.name
        return switch (question.kind == .script, interpreter, question.allowedWithoutApp) {
        case (true, let interpreter?, true): stored("The script \(name) (run by \(interpreter)) started while eNGF was not running.")
        case (true, let interpreter?, false): stored("eNGF stopped the script \(name) (run by \(interpreter)) before it opened.")
        case (true, nil, true): stored("The script \(name) started while eNGF was not running.")
        case (true, nil, false): stored("eNGF stopped the script \(name) before it opened.")
        case (false, _, true): stored("\(name.prefix(1).uppercased() + name.dropFirst()) (not notarized) started while eNGF was not running.")
        case (false, _, false): stored("eNGF stopped \(name) (not notarized) before it opened.")
        }
    }

    public static func finding(forAdded rule: LaunchRule, at now: Date) -> SecurityAlert {
        let message = switch rule.kind {
        case .codeHash: stored("\(rule.name) may no longer open (by code hash).")
        case .signingID: stored("\(rule.name) may no longer open (by signing identifier).")
        case .team: stored("\(rule.name) may no longer open (by team).")
        }
        return SecurityAlert(kind: .launchRuleAdded, severity: .info, message: message,
                      entity: "\(rule.kind.rawValue) \(rule.teamID ?? "") \(rule.value)", appNames: [rule.name], occurredAt: now)
    }

    public static func finding(for event: FileProtectionEvent, program: String) -> SecurityAlert {
        SecurityAlert(kind: .ownFilesTouched, severity: .warning,
                      message: ownFilesSentence(event, program: program) + " "
                          + (event.denied ? stored("eNGF denied it.") : stored("It was allowed (Monitor Only).")),
                      entity: event.process.path, appNames: [program], occurredAt: event.at)
    }

    private static func ownFilesSentence(_ event: FileProtectionEvent, program: String) -> String {
        switch event.action {
        case .write: stored("\(program) tried to write to \(event.path).")
        case .create: stored("\(program) tried to create a file in \(event.path).")
        case .rename: stored("\(program) tried to rename or move \(event.path).")
        case .delete: stored("\(program) tried to delete \(event.path).")
        case .link: stored("\(program) tried to make a link to \(event.path).")
        case .attributes: stored("\(program) tried to change the permissions of \(event.path).")
        case .mount: stored("\(program) tried to mount a volume over \(event.path).")
        }
    }
}
