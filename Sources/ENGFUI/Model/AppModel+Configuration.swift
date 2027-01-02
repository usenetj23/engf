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
        checkConfiguration(config)
        configurationChanged()
        guard !storeUnreadable else { return }
        send(config)
    }

    func changeRulesTogether<T>(_ change: () throws -> T) rethrows -> T {
        guard !isChangingRulesTogether else { return try change() }
        isChangingRulesTogether = true
        let result: T
        do { result = try change() } catch { isChangingRulesTogether = false; throw error }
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

    func checkConfiguration(_ config: RuleEngine.Configuration) {
        let found = ConfigurationValidator.check(config)
        let wasHeldBack = heldBack != nil
        if found != configurationProblems { configurationProblems = found }
        let problems = found.filter(\.holdsBack).map(\.text).joined(separator: "\n")
        guard problems != heldBackTold else { return }
        heldBackTold = problems
        persist(.setting(StoreKey.heldBackProblems, problems))
        if !wasHeldBack, heldBack != nil { noteHeldBackChanges() }
    }

    private var heldBack: String? {
        let problems = configurationProblems.filter(\.holdsBack)
        guard !problems.isEmpty else { return nil }
        return (problems.prefix(2).map { shown($0.text) } + (problems.count > 2 ? [tr("and \(problems.count - 2) more")] : [])).joined(separator: "; ")
    }

    var filterRulesProblem: String? {
        if storeUnreadable { return unreadableStoreText }
        if holdsFilterBack { return skippedRowsProblem ?? damagedSettingsProblem }
        let isAnswering = extensionHealth.lastSeen != nil, refusal = extensionHealth.fault.flatMap { $0.kind.isRefusal ? $0 : nil }
        if let heldBack {
            if !isAnswering { return tr("Changes are not used until this is corrected: \(heldBack)") }
            if let refusal, refusal.kind != .rejected { return tr("The filter has no rules from eNGF until this is corrected: \(heldBack)") }
            return tr("The filter keeps the rules it has until this is corrected: \(heldBack)")
        }
        guard isAnswering else { return nil }
        if let refusal { return shown(refusal.summary) }
        return extensionHealth.isInSync ? nil : tr("The filter holds other rules than the ones shown here. They were sent again.")
    }

    var unreadableStoreText: String { tr("eNGF could not read its data. The filter keeps the rules it last received.") }

    func requireReadableStore() throws {
        guard storeUnreadable else { return }
        throw storeProblem ?? ModelError(title: tr("eNGF could not read its data"), message: unreadableStoreText)
    }

    var filterRulesNote: String? { filterRulesProblem == nil ? nil : tr("Rules shown are not in force") }

    func problem(of rule: Rule) -> String? { rule.unknownConditionProblem ?? configurationProblems.first { $0.ruleID == rule.id }.map { shown($0.text) } }

    private func send(_ config: RuleEngine.Configuration) {
        guard mayReachFilter else { return }
        configurationSent = Task { await deliver(config) }
    }

    private var mayReachFilter: Bool { backend != nil && !storeUnreadable && !holdsFilterBack }

    func deliver(_ config: RuleEngine.Configuration) async {
        guard mayReachFilter else { return }
        await backend?.apply(configuration: config)
    }

    func engineAside(for config: RuleEngine.Configuration) -> RuleEngine {
        (evaluator as? CachedRuleEvaluator)?.engine(previewing: config) ?? RuleEngine(config)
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
        showOwnMode(next)
    }

    func showOwnMode(_ next: OperatingMode) {
        if modeUnderManagement != nil { modeUnderManagement = next } else { mode = next }
    }

    static func flag(_ on: Bool) -> String { on ? "1" : "0" }

    public func setMode(_ newMode: OperatingMode, by origin: ChangeOrigin = .app) {
        guard newMode != mode || origin == .app else { return }
        guard permits(.mode, by: origin) else { return }
        if origin != .app, let end = settings.learningUntil { closeLearning(endingAt: end) }
        adoptMode(newMode)
        pushConfiguration()
    }

    public func setFilterEnabled(_ enabled: Bool, by origin: ChangeOrigin = .app) {
        guard permits(.filter(enabled), by: origin) else { return }
        if enabled, !filterEnabled { endHoldingBackAsStricter() }
        filterEnabled = enabled
        persist(.setting(StoreKey.filterEnabled, Self.flag(enabled)))
        let config = engineConfiguration
        refreshDenyAllRule(config)
        checkConfiguration(config)
        scheduleVerdictReevaluation()
        refreshRouting()
        guard let filter = backend else { return }
        Task {
            await filter.setEnabled(enabled)
            await deliver(config)
        }
    }

    public func setMonitorOnly(_ enabled: Bool, by origin: ChangeOrigin = .app) {
        guard permits(.monitorOnly(enabled), by: origin) else { return }
        if !enabled, monitorOnly { endHoldingBackAsStricter() }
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
