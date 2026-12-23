import Foundation
import ENGFCore

extension AppModel {
    public func pushConfiguration() {
        if isChangingRulesTogether { return }
        endLettingPastBlocks()
        checkedPrograms.removeAll()
        syncLinkWatches()
        let config = guardedConfiguration(engineConfiguration)
        refreshDenyAllRule(config)
        configurationChanged()
        guard !storeUnreadable else { return }
        send(config)
    }

    func changeRulesTogether<T>(_ change: () -> T) -> T {
        guard !isChangingRulesTogether else { return change() }
        isChangingRulesTogether = true
        let result = change()
        isChangingRulesTogether = false
        pushConfiguration()
        return result
    }

    private func configurationChanged() {
        scheduleVerdictReevaluation()
        watchUntilQuitApps()
        auditRules()
        refreshSinkholeIfNeeded()
        scheduleRuleSync()
        observeRuleChange()
        refreshRouting()
        exitRefreshCheck()
    }

    private func send(_ config: RuleEngine.Configuration) {
        guard let filter = backend else { return }
        configurationSent = Task { await filter.apply(configuration: config) }
    }

    func refreshDenyAllRule(_ config: RuleEngine.Configuration) {
        guard config.filterEnabled, config.mode == .alert, !config.monitorOnly else {
            if denyAllRuleID != nil { denyAllRuleID = nil }
            return
        }
        let engine = (evaluator as? CachedRuleEvaluator)?.engine(for: config) ?? RuleEngine(config)
        let id = engine.denyAllRule(at: clock())?.id
        if id != denyAllRuleID { denyAllRuleID = id }
    }

    func fail(_ title: String, _ message: String) { lastError = ModelError(title: title, message: message) }

    func adoptMode(_ next: OperatingMode) {
        persist(.setting(StoreKey.mode, next.rawValue))
        if modeUnderManagement != nil { modeUnderManagement = next } else { mode = next }
    }

    static func flag(_ on: Bool) -> String { on ? "1" : "0" }

    public func setMode(_ newMode: OperatingMode, by origin: ChangeOrigin = .app) {
        guard newMode != mode || origin == .app else { return }
        guard !refusesManagedChange(managesMode, by: origin), permitsChange(by: origin) else { return }
        if origin != .app, let end = settings.learningUntil { closeLearning(endingAt: end) }
        adoptMode(newMode)
        pushConfiguration()
    }

    public func setFilterEnabled(_ enabled: Bool, by origin: ChangeOrigin = .app) {
        guard !refusesManagedChange(managedEnforces && !enabled, by: origin), permitsChange(by: origin, raisesProtection: enabled) else { return }
        filterEnabled = enabled
        persist(.setting(StoreKey.filterEnabled, Self.flag(enabled)))
        let config = engineConfiguration
        refreshDenyAllRule(config)
        scheduleVerdictReevaluation()
        refreshRouting()
        guard let filter = backend else { return }
        let keepsOwnState = storeUnreadable
        Task {
            await filter.setEnabled(enabled)
            if !keepsOwnState { await filter.apply(configuration: config) }
        }
    }

    public func setMonitorOnly(_ enabled: Bool, by origin: ChangeOrigin = .app) {
        guard !refusesManagedChange(managedEnforces && enabled, by: origin), permitsChange(by: origin, raisesProtection: !enabled) else { return }
        monitorOnly = enabled
        persist(.setting(StoreKey.monitorOnly, Self.flag(enabled)))
        pushConfiguration()
        if !enabled { dropSuggestions() }
    }

    public func switchProfile(_ id: UUID, by origin: ChangeOrigin = .app) {
        guard let next = profiles.first(where: { $0.id == id }), appliesHere(next), permitsChange(by: origin) else { return }
        let resolversBefore = activeProfile?.dnsDomainResolvers
        activeProfileID = id
        persist(.setting(StoreKey.activeProfileID, id.uuidString))
        if next.dnsDomainResolvers != resolversBefore { refreshDNSResolver() }
        adoptMode(settings.learningUntil != nil && next.mode == .alert ? .silentAllow : next.mode)
        pushConfiguration()
    }
}
