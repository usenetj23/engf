import Foundation

public struct LaunchItemLedger: Sendable, Codable, Hashable {
    public static let capacity = 2_000
    static let unreadableMark = "environment unreadable"
    public private(set) var known: [String: String] = [:]

    public init() {}

    public mutating func record(_ notice: SystemNotice) -> Bool {
        let path = notice.path ?? ""
        let unreadable = notice.isEnvironmentUnreadable == true ? "\n\(LaunchItemLedger.unreadableMark)" : ""
        let program = path + (notice.insertedLibraries.map { "\n\(LaunchItemEnvironment.variable)=\($0)" } ?? unreadable)
        if known[notice.name] == program { return false }
        if notice.insertedLibraries == nil, notice.isEnvironmentUnreadable != true, let stored = known[notice.name], stored.hasPrefix(path + "\n") {
            known[notice.name] = program
            return false
        }
        if known.count >= Self.capacity, known[notice.name] == nil { known.removeAll() }
        known[notice.name] = program
        return true
    }
}

public struct FailedLoginTally: Sendable {
    public static let window: TimeInterval = 600
    public static let warningCount = 5
    private static let capacity = 256
    private var failures: [String: [(at: Date, count: Int)]] = [:]

    public init() {}

    public mutating func record(_ notice: SystemNotice) -> Int {
        let from = notice.address ?? ""
        let start = notice.at.addingTimeInterval(-Self.window)
        if failures.count >= Self.capacity { failures = failures.filter { ($0.value.last?.at ?? .distantPast) > start } }
        if failures.count >= Self.capacity { failures.removeAll() }
        var recent = (failures[from] ?? []).filter { $0.at > start }
        recent.append((notice.at, notice.count))
        failures[from] = Array(recent.suffix(Self.capacity))
        return recent.reduce(0) { $0 + $1.count }
    }
}

public enum SystemNoticeFindings {
    public static func finding(for notice: SystemNotice, program: String?, failures: Int = 0) -> SecurityAlert? {
        let who = program ?? notice.name
        let by = notice.addedBy.map { " Added by \(($0 as NSString).lastPathComponent)." } ?? ""
        let signer = notice.teamID.map { ", signed by team \($0)" } ?? ""
        switch notice.kind {
        case .launchItem:
            let starts = notice.path.map { " It starts \($0)\(signer)." } ?? ""
            let unreadable = notice.isEnvironmentUnreadable == true
            let inserts = notice.insertedLibraries.map { " Its \(LaunchItemEnvironment.variable) loads \($0) into the program." }
                ?? (unreadable ? " Its property list could not be read, so the libraries it loads into the program are not known." : "")
            return alert(.launchItem, notice.isManaged && notice.insertedLibraries == nil && !unreadable ? .info : .warning,
                         "\(who) was set to start by itself (\((notice.name as NSString).lastPathComponent)).\(starts)\(inserts)\(by)",
                         entity: notice.name, program: who, notice)
        case .remoteLogin, .screenSharing:
            return login(notice, failures: failures)
        case .malware:
            return alert(.malwareFound, .critical, "XProtect found \(notice.name)\(notice.path.map { " in \($0)" } ?? "").",
                         entity: notice.path ?? notice.name, program: program, notice)
        case .gatekeeperOverride:
            return alert(.gatekeeperOverridden, .warning, "\(who) was opened although Gatekeeper had stopped it\(signer).",
                         entity: notice.path ?? notice.name, program: program, notice)
        case .signatureInvalid:
            return alert(.signatureInvalidated, .warning, "The signature of \(who) stopped being valid while it ran: its code in memory changed.",
                         entity: notice.path ?? notice.name, program: program, notice)
        case .permission:
            let permission = WatchedPermission(rawValue: notice.name)?.title ?? notice.name
            let subject = program ?? notice.signingID ?? notice.path ?? "A program"
            return alert(.permissionGranted, notice.isManaged ? .warning : .info,
                         "\(subject) was given \(permission)\(notice.isManaged ? " without you being asked" : "").",
                         entity: "\(notice.signingID ?? notice.path ?? subject) \(permission)", program: subject, notice)
        case .profile:
            return alert(.profileAdded, notice.isManaged ? .info : .warning,
                         "The configuration profile \"\(notice.name)\" was \(notice.succeeded ? "installed" : "updated").\(by)",
                         entity: notice.signingID ?? notice.name, program: nil, notice)
        }
    }

    private static func login(_ notice: SystemNotice, failures: Int) -> SecurityAlert? {
        let service = notice.kind == .remoteLogin ? "Remote Login (SSH)" : "Screen Sharing"
        let source = notice.address.map { "from \($0)" } ?? "from an address macOS does not name"
        let program = notice.kind == .remoteLogin ? "sshd" : "screensharingd"
        let isLocal = notice.address.flatMap(IPAddress.init).map { $0.isLocalNetwork || $0.isLoopback } ?? false
        let entity = notice.address ?? program
        guard notice.succeeded else {
            let many = failures >= FailedLoginTally.warningCount
            return alert(.remoteLogin, many ? .warning : .info,
                         "\(failures == 1 ? "A failed login" : "\(failures) failed logins") to \(service) \(source).",
                         entity: entity, program: program, notice)
        }
        return alert(.remoteLogin, isLocal ? .info : .warning,
                     "\(notice.user.map { "\($0) logged in" } ?? "Someone logged in") through \(service) \(source).",
                     entity: entity, program: program, notice)
    }

    private static func alert(_ kind: SecurityAlertKind, _ severity: AlertSeverity, _ message: String, entity: String, program: String?,
                              _ notice: SystemNotice) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: severity, message: message, entity: entity, appNames: program.map { [$0] } ?? [],
                      occurredAt: notice.at)
    }

    public static func finding(for event: SecretReadEvent, program: String) -> SecurityAlert {
        SecurityAlert(kind: .secretRead, severity: .warning,
                      message: "\(program) \(event.denied ? "tried to read" : "read") \(event.subject) (\(event.path)).\(event.denied ? " eNGF denied it." : "")",
                      entity: event.process.path, appNames: [program], occurredAt: event.at)
    }

    public static func finding(for found: SuspectConnection) -> SecurityAlert {
        let app = found.connection.app.name, host = found.connection.endpoint.displayHost
        let reader = (found.suspect.program as NSString).lastPathComponent
        return SecurityAlert(kind: .secretReadThenConnected, severity: .critical,
                             message: "\(reader) read \(found.suspect.subject ?? "secrets of another program"), then \(app) connected to \(host), which it had not used before.",
                             entity: host, appNames: [app], occurredAt: found.connection.firstSeen)
    }

    public static func finding(for event: AutostartEvent, program: String) -> SecurityAlert {
        let starter = event.startedBy.map { " It was started by \(($0 as NSString).lastPathComponent)." } ?? ""
        let what = switch event.place {
        case .shellStartup, .cronTable: "changed the \(event.place.title) \(event.path)"
        case .loginHook, .logoutHook: "set the \(event.place.title) of macOS (\((event.path as NSString).lastPathComponent))"
        }
        return SecurityAlert(kind: .autostartChanged, severity: event.bySystemDaemon == true ? .info : .warning, message: "\(program) \(what).\(starter)",
                             entity: event.place == .shellStartup || event.place == .cronTable ? event.path : "\(event.path) \(event.place.rawValue)",
                             appNames: [program], occurredAt: event.at)
    }

    public static func finding(for event: EncryptionEvent, program: String) -> SecurityAlert {
        let folder = (event.path as NSString).deletingLastPathComponent
        return SecurityAlert(kind: .filesEncrypted, severity: .critical,
                             message: "\(program) replaced \(event.files) files with data that looks encrypted, the last one in \(folder). "
                                 + (event.isPaused ? "eNGF paused it: let it go on or end it." : "eNGF did not stop it."),
                             entity: entity(of: event), appNames: [program], occurredAt: event.at)
    }

    public static func entity(of event: EncryptionEvent) -> String { "\(event.process.path) \(event.process.pid ?? 0).\(event.pidVersion)" }

    public static func finding(for event: TellingLaunchEvent, program: String) -> SecurityAlert {
        let tool = (event.launch.tool as NSString).lastPathComponent, starter = (event.startedBy as NSString).lastPathComponent
        let what = switch event.launch {
        case .passwordDialog: "asked for a password in a window of its own"
        case .gatekeeperOff: "asked macOS to turn Gatekeeper off"
        case .remoteLoginOn: "asked macOS to turn Remote Login (SSH) on"
        case .passwordTried: "tried the password of an account"
        }
        let through = event.responsible == nil ? tool : "\(starter) and \(tool)"
        return SecurityAlert(kind: .tellingLaunch, severity: .warning, message: "\(event.isLaunchItem ? "A launch item" : program) \(what), through \(through).",
                             entity: "\(event.launch.rawValue) \(event.program)", appNames: event.isLaunchItem ? [] : [program], occurredAt: event.at)
    }

    public static func finding(for denial: LaunchDenial, program: String) -> SecurityAlert {
        let starter = denial.startedBy.map { " \(($0 as NSString).lastPathComponent) tried to start it." } ?? ""
        return SecurityAlert(kind: .launchStopped, severity: .info, message: "eNGF did not open \(program).\(starter)", entity: denial.path,
                             appNames: [program], occurredAt: denial.at)
    }

    public static func finding(for question: LaunchQuestion, origin: DownloadOrigin?, ranBefore: Bool = false) -> SecurityAlert {
        let starter = question.startedBy.map { " \(($0 as NSString).lastPathComponent) started it." } ?? ""
        let what = question.kind == .script
            ? "the script \(question.name)\(question.interpreter.map { " (run by \(($0 as NSString).lastPathComponent))" } ?? "")"
            : "\(question.name) (\(Notarization.notNotarized.title.lowercased()))"
        let downloaded = origin.map { origin in
            origin.agent == nil && origin.date == nil ? " It was downloaded." : " It was downloaded \(origin.text.prefix(1).lowercased() + origin.text.dropFirst())."
        } ?? (question.isUnread ? " eNGF did not read whether it was downloaded (a network volume, or no time to read it)." : "")
        let message = question.allowedWithoutApp
            ? "\(what.prefix(1).uppercased() + what.dropFirst()) started while eNGF was not running.\(downloaded)\(starter)"
            : "eNGF stopped \(what) before it opened.\(ranBefore ? " It had started before, while eNGF was not running." : "")\(downloaded)\(starter)"
        return SecurityAlert(kind: .launchAsked, severity: .warning, message: message, entity: "\(question.path) \(question.content ?? "")",
                             appNames: [question.name], occurredAt: question.at)
    }

    public static func finding(forAdded rule: LaunchRule, at now: Date) -> SecurityAlert {
        SecurityAlert(kind: .launchRuleAdded, severity: .info, message: "\(rule.name) may no longer open (by \(rule.kind.title.lowercased())).",
                      entity: "\(rule.kind.rawValue) \(rule.teamID ?? "") \(rule.value)", appNames: [rule.name], occurredAt: now)
    }

    public static func finding(for event: FileProtectionEvent, program: String) -> SecurityAlert {
        SecurityAlert(kind: .ownFilesTouched, severity: .warning,
                      message: "\(program) tried to \(event.action.phrase) \(event.path). \(event.denied ? "eNGF denied it." : "It was allowed (Monitor Only).")",
                      entity: event.process.path, appNames: [program], occurredAt: event.at)
    }
}
