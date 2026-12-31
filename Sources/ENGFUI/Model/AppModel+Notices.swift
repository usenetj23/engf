import Foundation
import ENGFCore

extension AppModel {
    static let unansweredQuiet: TimeInterval = 60
    static let silentQuiet: TimeInterval = 3600
    static let notSavedQuiet: TimeInterval = 86_400
    private static let noticeCategory = "notice"

    func noticeProfileSwitch(to profile: Profile) {
        guard settings.notificationsEnabled, settings.notifyOnProfileSwitch else { return }
        postNotification(tr("Profile switched"), tr("\(profile.title) is now active."), Self.noticeCategory)
    }

    func noticeCall(started: Bool, profile: Profile) {
        guard settings.notificationsEnabled, settings.notifyOnProfileSwitch else { return }
        postNotification(started ? tr("Call detected") : tr("Call ended"), started ? tr("\(profile.title) is active while the microphone is in use.") : tr("\(profile.title) is active again."), Self.noticeCategory)
    }

    func noticeProgramUpdated(_ app: AppIdentity, rules count: Int) {
        guard settings.notificationsEnabled else { return }
        postNotification(tr("\(app.name) was updated"), tr("Its \(count) rules apply to the new version, signed by the same developer."), Self.noticeCategory)
    }

    func noticeProgramChanged(_ app: AppIdentity, rules count: Int) {
        guard settings.notificationsEnabled else { return }
        postNotification(tr("\(app.name) changed"), tr("Its \(count) rules were made for an earlier version and do not apply. Review them in Tidy Up."), Self.noticeCategory)
    }

    func noticeUnknownNetwork(_ name: String?) {
        guard settings.notificationsEnabled else { return }
        postNotification(tr("New network"), name.map { tr("\($0) is not known. Choose a profile for it in eNGF.") } ?? tr("A network is not known. Choose a profile for it in eNGF."), Self.noticeCategory)
    }

    func noticeSyncOffers(_ names: [String]) {
        guard settings.notificationsEnabled, settings.notifyOnSyncOffers, !names.isEmpty else { return }
        let body = names.count == 1 ? tr("\(names[0]) has changes to review in Settings, Privacy & Data, Sync.")
            : tr("\(names.count) other Macs have changes to review in Settings, Privacy & Data, Sync.")
        postNotification(tr("Changes waiting"), body, Self.noticeCategory)
    }

    func noticeListFailure(_ name: String, _ reason: String, title: String = tr("Blocklist not updated")) {
        guard settings.notificationsEnabled, settings.notifyOnListFailures else { return }
        postNotification(title, "\(name): \(shown(reason))", Self.noticeCategory)
    }

    func noticeConfigurationFault(_ fault: ConfigurationFault) {
        guard settings.notificationsEnabled, fault.kind != .keyLate else { return }
        let title = switch fault.kind {
        case .rejected, .rejectedFirst: tr("Rules not applied")
        case .onlyEssentials, .unusableSaved, .keyUnavailable: tr("No rules in force")
        case .notSaved: tr("Rules not saved")
        case .restoredPrevious, .keyLate: tr("Saved rules not read")
        case .blocklistsMissing: tr("Blocklists missing")
        case .blocklistsUnsaved: tr("Blocklists not saved")
        case .managedRefused: tr("Managed settings refused")
        }
        postNotification(title, shown(fault.summary), Self.noticeCategory)
    }

    func noticeDecision(_ c: Connection) {
        guard settings.notificationsEnabled, !isLateReport(c) || c.verdict.wasUnanswered && c.lastSeen >= startedAt else { return }
        let body = c.verdict.action == .deny ? tr("\(c.app.name) to \(c.endpoint.displayHost) was denied.")
            : tr("\(c.app.name) to \(c.endpoint.displayHost) was allowed.")
        if c.verdict.wasUnanswered {
            guard settings.notifyOnTimeouts, isDue("unanswered:\(c.app.id)", every: Self.unansweredQuiet) else { return }
            postNotification(tr("Alert not answered"), body, Self.noticeCategory)
        } else if case .modeDefault(let mode) = c.verdict.source, mode != .alert {
            guard settings.notifyOnSilentDecisions, settings.learningUntil == nil,
                  isDue("silent:\(c.app.id)", every: Self.silentQuiet) else { return }
            postNotification(tr("Decided without asking"), body, Self.noticeCategory)
        }
    }

    func isLateReport(_ c: Connection) -> Bool { isLate(c.lastSeen) }

    func isLate(_ date: Date) -> Bool {
        clock().timeIntervalSince(date) > TimeInterval(settings.alertTimeout) + Self.lateReportSlack
    }

    private static let lateReportSlack: TimeInterval = 60

    private func isDue(_ key: String, every interval: TimeInterval) -> Bool {
        let now = clock()
        guard Due.isDue(noticedAt[key], every: interval, now: now) else { return false }
        noticedAt[key] = now
        return true
    }
}

extension AppModel {
    func noteConfigurationFault(_ fault: ConfigurationFault) {
        if fault.kind == .notSaved, !isDue("notSaved:\(fault.digest):\(fault.reason)", every: Self.notSavedQuiet) { return }
        let action = switch fault.kind {
        case .rejected, .rejectedFirst: "filter rejected rules"
        case .onlyEssentials: "filter has no rules in force"
        case .keyUnavailable: "filter cannot unlock saved rules"
        case .keyLate: "filter unlocked saved rules late"
        case .restoredPrevious: "filter restored previous rules"
        case .unusableSaved: "filter saved rules unusable"
        case .notSaved: "filter could not save rules"
        case .blocklistsMissing: "filter blocklists missing"
        case .blocklistsUnsaved: "filter blocklists not saved"
        case .managedRefused: "filter refused managed settings"
        }
        auditLog?.append(action, fault.reason)
        noticeConfigurationFault(fault)
    }

    func noteHeldBackChanges() {
        auditLog?.append("rules held back", Localization.inEnglish { filterRulesProblem ?? "" })
        guard settings.notificationsEnabled, let problem = filterRulesProblem else { return }
        postNotification(tr("Rules not applied"), problem, Self.noticeCategory)
    }
}
