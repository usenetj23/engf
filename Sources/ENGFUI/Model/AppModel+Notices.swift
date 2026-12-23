import Foundation
import ENGFCore

extension AppModel {
    static let unansweredQuiet: TimeInterval = 60
    static let silentQuiet: TimeInterval = 3600
    static let notSavedQuiet: TimeInterval = 86_400
    private static let noticeCategory = "notice"

    func noticeProfileSwitch(to profile: Profile) {
        guard settings.notificationsEnabled, settings.notifyOnProfileSwitch else { return }
        postNotification("Profile switched", "\(profile.name) is now active.", Self.noticeCategory)
    }

    func noticeCall(started: Bool, profile: Profile) {
        guard settings.notificationsEnabled, settings.notifyOnProfileSwitch else { return }
        postNotification(started ? "Call detected" : "Call ended", started ? "\(profile.name) is active while the microphone is in use." : "\(profile.name) is active again.", Self.noticeCategory)
    }

    func noticeProgramUpdated(_ app: AppIdentity, rules count: Int) {
        guard settings.notificationsEnabled else { return }
        let rules = count == 1 ? "Its rule applies" : "Its \(count) rules apply"
        postNotification("\(app.name) was updated", "\(rules) to the new version, signed by the same developer.", Self.noticeCategory)
    }

    func noticeProgramChanged(_ app: AppIdentity, rules count: Int) {
        guard settings.notificationsEnabled else { return }
        let rules = count == 1 ? "Its rule was" : "Its \(count) rules were"
        postNotification("\(app.name) changed", "\(rules) made for an earlier version and do not apply. Review them in Tidy Up.", Self.noticeCategory)
    }

    func noticeUnknownNetwork(_ name: String?) {
        guard settings.notificationsEnabled else { return }
        postNotification("New network", "\(name ?? "A network") is not known. Choose a profile for it in eNGF.", Self.noticeCategory)
    }

    func noticeSyncOffers(_ names: [String]) {
        guard settings.notificationsEnabled, settings.notifyOnSyncOffers, !names.isEmpty else { return }
        let from = names.count == 1 ? names[0] : "\(names.count) other Macs"
        postNotification("Changes waiting", "\(from) has changes to review in Settings, Privacy & Data, Sync.", Self.noticeCategory)
    }

    func noticeListFailure(_ name: String, _ reason: String, title: String = "Blocklist not updated") {
        guard settings.notificationsEnabled, settings.notifyOnListFailures else { return }
        postNotification(title, "\(name): \(reason)", Self.noticeCategory)
    }

    func noticeConfigurationFault(_ fault: ConfigurationFault) {
        guard settings.notificationsEnabled else { return }
        let title = switch fault.kind {
        case .rejected: "Rules not applied"
        case .notSaved: "Rules not saved"
        case .restoredPrevious, .unusableSaved: "Saved rules not read"
        case .blocklistsMissing: "Blocklists missing"
        case .blocklistsUnsaved: "Blocklists not saved"
        case .managedRefused: "Managed settings refused"
        }
        postNotification(title, fault.summary, Self.noticeCategory)
    }

    func noticeDecision(_ c: Connection) {
        guard settings.notificationsEnabled, !isLateReport(c) || c.verdict.wasUnanswered && c.lastSeen >= startedAt else { return }
        let verb = c.verdict.action == .deny ? "denied" : "allowed"
        let body = "\(c.app.name) to \(c.endpoint.displayHost) was \(verb)."
        if c.verdict.wasUnanswered {
            guard settings.notifyOnTimeouts, isDue("unanswered:\(c.app.id)", every: Self.unansweredQuiet) else { return }
            postNotification("Alert not answered", body, Self.noticeCategory)
        } else if case .modeDefault(let mode) = c.verdict.source, mode != .alert {
            guard settings.notifyOnSilentDecisions, settings.learningUntil == nil,
                  isDue("silent:\(c.app.id)", every: Self.silentQuiet) else { return }
            postNotification("Decided without asking", body, Self.noticeCategory)
        }
    }

    func isLateReport(_ c: Connection) -> Bool { isLate(c.lastSeen) }

    func isLate(_ date: Date) -> Bool {
        clock().timeIntervalSince(date) > TimeInterval(settings.alertTimeout) + Self.lateReportSlack
    }

    private static let lateReportSlack: TimeInterval = 60

    private func isDue(_ key: String, every interval: TimeInterval) -> Bool {
        let now = clock()
        if let last = noticedAt[key], now.timeIntervalSince(last) < interval { return false }
        noticedAt[key] = now
        return true
    }
}

extension AppModel {
    func noteConfigurationFault(_ fault: ConfigurationFault) {
        if fault.kind == .notSaved, !isDue("notSaved:\(fault.digest):\(fault.reason)", every: Self.notSavedQuiet) { return }
        let action = switch fault.kind {
        case .rejected: "filter rejected rules"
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
}
