import Foundation
import ENGFCore

extension AppModel {
    var guardedRiskyKinds: Set<RiskyChange> { Set(RiskyChange.allCases).subtracting([.lockdown]) }

    public func revertSecondsLeft(at now: Date) -> Int? {
        revertWindow.map { max(0, Int($0.deadline.timeIntervalSince(now).rounded(.up))) }
    }

    func guardedConfiguration(_ next: RuleEngine.Configuration) -> RuleEngine.Configuration {
        var plain = next
        plain.revertWindow = nil
        if let previous = lastPushedConfiguration { updateRevertWindow(from: previous, to: plain) }
        lastPushedConfiguration = plain
        var sent = plain
        sent.revertWindow = revertWindow.map { RevertWindow(id: $0.id, deadline: $0.deadline, kinds: $0.kinds) }
        return sent
    }

    private func updateRevertWindow(from previous: RuleEngine.Configuration, to next: RuleEngine.Configuration) {
        let now = clock(), window = revertWindow
        guard window != nil || settings.revertRiskyChanges else { return }
        let plan = RevertPlan(from: window?.plan?.applied(to: previous) ?? previous, to: next, guarding: guardedRiskyKinds)
        switch RevertWindow.step(open: window, risky: plan.kinds, isGuarded: settings.revertRiskyChanges, seconds: settings.revertSeconds, now: now) {
        case .stay: break
        case .close:
            auditLog?.append("risky change", "Undone by hand before the deadline", at: now)
            setRevertWindow(nil)
        case .open(let deadline):
            setRevertWindow(RevertWindow(deadline: deadline, kinds: plan.kinds, plan: plan))
            let seconds = Int(deadline.timeIntervalSince(now).rounded())
            auditLog?.append("risky change", "\(Localization.inEnglish { RiskyChange.titles(plan.kinds) }): put back in \(seconds) s unless kept", at: now)
        case .grow(let deadline):
            let grown = window.map { RevertWindow(id: $0.id, deadline: deadline, kinds: plan.kinds, plan: plan) }
            if grown != window { setRevertWindow(grown) }
        }
    }

    public func keepRiskyChange() {
        guard let window = revertWindow else { return }
        setRevertWindow(nil)
        auditLog?.append("risky change", "Kept: \(Localization.inEnglish { RiskyChange.titles(window.kinds) })", at: clock())
        pushConfiguration()
    }

    public func revertRiskyChange() {
        guard revertWindow != nil else { return }
        putBackRiskyChange(reason: "Put back by you", byUser: true)
    }

    func noteRevert(_ notice: RevertNotice) {
        guard revertWindow?.id == notice.id else { return }
        putBackRiskyChange(reason: "Put back by the filter, not kept in time", byUser: false)
    }

    private func putBackRiskyChange(reason: String, byUser: Bool) {
        guard let window = revertWindow else { return }
        setRevertWindow(nil)
        if let plan = window.plan { applyRevertPlan(plan) }
        reportRevert(window, reason: reason, byUser: byUser)
        pushConfiguration()
    }

    private func reportRevert(_ window: RevertWindow, reason: String, byUser: Bool) {
        let titles = RiskyChange.titles(window.kinds)
        auditLog?.append("risky change", "\(reason): \(Localization.inEnglish { RiskyChange.titles(window.kinds) })", at: clock())
        guard !byUser else { return }
        postNotification(tr("Change put back"), tr("\(titles) was not kept in time, so the earlier setting is back."), "notice")
        lastError = ModelError(title: tr("Change put back"),
                               message: tr("\(titles) was not kept in time, so eNGF put back the earlier setting. Make the change again and choose Keep Changes to keep it."))
    }

    func applyRevertPlan(_ plan: RevertPlan) {
        if let on = plan.lockdown, lockdown != on {
            lockdown = on
            persist(.setting(StoreKey.lockdown, on ? "1" : ""))
        }
        if let earlier = plan.mode, (modeUnderManagement ?? mode) != earlier { adoptMode(earlier) }
        if let on = plan.vpnKillSwitch, settings.vpnKillSwitch != on {
            let old = settings
            settings.vpnKillSwitch = on
            persistSettings(replacing: old)
        }
        takeBackRules(plan.rules, off: plan.disabledRules)
    }

    func setRevertWindow(_ window: RevertWindow?) {
        revertWindow = window
        revertExpiry?.cancel()
        revertExpiry = nil
        guard let window else {
            persist(.setting(StoreKey.revertWindow, ""))
            return
        }
        if let data = try? JSONEncoder().encode(window) { persist(.setting(StoreKey.revertWindow, String(decoding: data, as: UTF8.self))) }
        scheduleRevertExpiry(window)
    }

    private func scheduleRevertExpiry(_ window: RevertWindow) {
        revertExpiry = Task { [weak self] in
            let wait = window.deadline.timeIntervalSince(self?.clock() ?? Date())
            if wait > 0 { try? await Task.sleep(for: .seconds(wait)) }
            guard !Task.isCancelled, let self, self.revertWindow?.id == window.id else { return }
            self.putBackRiskyChange(reason: "Put back, not kept in time", byUser: false)
        }
    }

    func restoreRevertWindow(from raw: String?) -> Bool {
        guard let raw, !raw.isEmpty else { return true }
        let window: RevertWindow
        do {
            window = try JSONDecoder().decode(RevertWindow.self, from: Data(raw.utf8))
        } catch {
            log.error("the saved revert window could not be read: \(String(describing: error), privacy: .public)")
            persist(.setting(StoreKey.revertWindow, ""))
            return false
        }
        guard window.isOver(at: clock()) else {
            revertWindow = window
            scheduleRevertExpiry(window)
            return true
        }
        persist(.setting(StoreKey.revertWindow, ""))
        if let plan = window.plan { applyRevertPlan(plan) }
        reportRevert(window, reason: "Put back at launch, not kept in time", byUser: false)
        return true
    }
}
