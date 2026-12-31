import Darwin
import Foundation
import ENGFCore

extension AppModel {
    private static let programNoticeCapacity = 200
    private static let launchItemAge: TimeInterval = 600

    public func setEndpointCapabilities(_ states: EndpointCapabilities) {
        guard endpointCapabilities != states else { return }
        endpointCapabilities = states
    }

    func endpointState(of capability: KeyPath<EndpointCapabilities, EndpointClientState?>) -> CaptureAccessState {
        guard captureAccessState.isActive, let client = endpointCapabilities[keyPath: capability] else { return captureAccessState }
        return CaptureAccessState(client: client)
    }

    public func receiveEndpointReports(_ reports: EndpointReports) {
        var alerts: [SecurityAlert] = []
        if settings.fileProtectionMode != .off { alerts += reports.fileChanges.map(finding(for:)) }
        if settings.secretAccessMode != .off {
            let reads = reports.secretReads.filter { $0.place == nil || settings.envFileMode != .off }
            alerts += reads.map(finding(for:))
            noteSecretReaders(reads)
        }
        if settings.systemNoticesEnabled { alerts += reports.notices.compactMap(finding(for:)) }
        if settings.autostartWatchEnabled {
            alerts += reports.autostartChanges.map { SystemNoticeFindings.finding(for: $0, program: Self.programName($0.process.path)) }
        }
        if settings.tellingLaunchesEnabled {
            alerts += reports.tellingLaunches.map { SystemNoticeFindings.finding(for: $0, program: Self.programName($0.program)) }
        }
        alerts += reports.encryptions.filter { settings.encryptionMode != .off || $0.isPaused }.map(noteEncryption)
        if settings.launchBlockingEnabled {
            alerts += reports.launchDenials.map { SystemNoticeFindings.finding(for: $0, program: Self.programName($0.path)) }
        }
        if settings.launchAskEnabled {
            for question in reports.launchQuestions {
                let origin = DownloadOrigin.read(path: question.path)
                var alert = SystemNoticeFindings.finding(for: question, origin: origin)
                var kept = question
                if launchQuestions[alert.id]?.allowedWithoutApp == true {
                    kept.allowedWithoutApp = true
                    alert = SystemNoticeFindings.finding(for: question, origin: origin, ranBefore: true)
                }
                noteLaunchQuestion(kept, for: alert.id)
                alerts.append(alert)
            }
        }
        if !reports.canaryChanges.isEmpty { noteCanaryChanges(reports.canaryChanges) }
        guard !alerts.isEmpty || !reports.canaryChanges.isEmpty else { return }
        for alert in alerts {
            raiseSticky(alert, keepFirstDate: false)
            auditLog?.append(Localization.inEnglish { alert.kind.title.lowercased() }, alert.message, at: alert.occurredAt)
        }
        let warnings = alerts.filter { $0.severity == .warning && isDetectionEnabled($0.kind) }
        if !warnings.isEmpty { notifyThreats(warnings, anySeverity: true) }
        refreshSecurityIntelligence(now: clock())
    }

    private func finding(for event: FileProtectionEvent) -> SecurityAlert {
        SystemNoticeFindings.finding(for: event, program: Self.programName(event.process.path))
    }

    private func finding(for event: SecretReadEvent) -> SecurityAlert {
        SystemNoticeFindings.finding(for: event, program: Self.programName(event.process.path))
    }

    private func noteSecretReaders(_ reads: [SecretReadEvent]) {
        for read in reads {
            var process = read.process
            process.pid = nil
            if let place = read.place {
                let reader = EnvFileReader(process: process, place: place)
                envFileReaders = Array(([reader] + envFileReaders.filter { $0.id != reader.id }).prefix(Self.captureAccessEventLimit))
                continue
            }
            secretReaders.removeAll { $0.reportKey == process.reportKey }
            secretReaders.insert(process, at: 0)
        }
        secretReaders = Array(secretReaders.prefix(Self.captureAccessEventLimit))
    }

    func noteSuspect(_ found: SuspectConnection) {
        let connection = found.connection, host = connection.endpoint.displayHost
        let isKnown = flows.values.contains {
            $0.app.id == connection.app.id && $0.endpoint.displayHost == host && $0.firstSeen < found.suspect.at
        }
        guard settings.secretAccessMode != .off, !isKnown else { return }
        let alert = SystemNoticeFindings.finding(for: found)
        raiseSticky(alert, keepFirstDate: false)
        auditLog?.append(Localization.inEnglish { alert.kind.title.lowercased() }, alert.message, at: alert.occurredAt)
        refreshSecurityIntelligence(now: clock())
    }

    var newestProfile: SecurityAlert? { stickyAlerts.values.filter { $0.kind == .profileAdded }.max { $0.occurredAt < $1.occurredAt } }

    private func finding(for notice: SystemNotice) -> SecurityAlert? {
        switch notice.kind {
        case .launchItem:
            guard isNewLaunchItem(notice) else { return nil }
        case .malware: remember(.malwareFound, about: notice.path)
        case .gatekeeperOverride: remember(.gatekeeperOverridden, about: notice.path)
        case .signatureInvalid: remember(.signatureInvalidated, about: notice.path)
        case .permission where notice.signingID.map(Self.isOwn) ?? false: return nil
        default: break
        }
        let failures = notice.succeeded ? 0 : failedLogins.record(notice)
        return SystemNoticeFindings.finding(for: notice, program: notice.path.map(Self.programName), failures: failures)
    }

    private func isNewLaunchItem(_ notice: SystemNotice) -> Bool {
        guard launchItems.record(notice) else { return false }
        if let text = launchItems.saved { persist(.setting(StoreKey.launchItems, text)) }
        if let path = notice.path, (path + "/").hasPrefix(Bundle.main.bundlePath + "/") { return false }
        guard notice.name.hasSuffix(".plist"), let changed = launchItemChanged(notice.name) else { return true }
        return notice.at.timeIntervalSince(changed) < Self.launchItemAge
    }

    nonisolated static func statusChange(of path: String) -> Date? {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(info.st_ctimespec.tv_sec))
    }

    private static func isOwn(_ signingID: String) -> Bool {
        signingID == FilterIPC.appBundleID || signingID.hasPrefix(FilterIPC.appBundleID + ".")
    }

    private func remember(_ warning: ProgramWarning, about path: String?) {
        guard let path, !path.isEmpty else { return }
        if programNotices.count >= Self.programNoticeCapacity, programNotices[path] == nil { programNotices.removeAll() }
        programNotices[path, default: []].insert(warning)
    }

    func systemWarnings(for alert: PendingAlert) -> [ProgramWarning] {
        let known = systemWarnings(for: alert.app)
        let reason: ProgramWarning? = switch alert.suspicion {
        case .readSecret: .secretRead
        case .signatureInvalid: .signatureInvalidated
        case .newServer: .newServerOfFlawedProgram
        case nil: nil
        }
        return (reason.map { [$0] } ?? []) + known.filter { $0 != reason }
    }

    func systemWarnings(for app: AppIdentity) -> [ProgramWarning] {
        guard !programNotices.isEmpty, !app.path.isEmpty else { return [] }
        let found = programNotices.filter { app.path == $0.key || app.path.hasPrefix($0.key + "/") }.values.reduce(into: Set()) { $0.formUnion($1) }
        return [.malwareFound, .signatureInvalidated, .gatekeeperOverridden].filter(found.contains)
    }

    static func programName(_ path: String) -> String {
        AppIdentityResolver.programName(path: path)
    }


    func blockableProgram(of alert: SecurityAlert) -> String? {
        guard alert.kind == .malwareFound, alert.entity.hasPrefix("/"), !alert.entity.hasSuffix(".app") else { return nil }
        return alert.entity
    }

    func isProgramBlocked(_ path: String) -> Bool { rules.contains { $0.isEnabled && $0.action == .deny && $0.condition == Self.everything(of: path) } }

    func blockProgram(_ path: String) {
        guard let group = defaultGroup, !isProgramBlocked(path) else { return }
        placeOnTop(addRule(Rule(action: .deny, condition: Self.everything(of: path), groupID: group.id)))
    }

    private static func everything(of path: String) -> RuleCondition {
        RuleCondition(app: .app(AppRef(name: programName(path), path: path, identifyBy: .path)), server: .any, port: .any,
                      transport: .any, direction: .both)
    }
}
