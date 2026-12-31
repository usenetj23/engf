import Foundation
import ENGFCore

extension AppModel {

    private var programWatch: ProgramWatch {
        var watch = ProgramWatch()
        watch.moreDoH = settings.updatesDoHList ? dohServices : nil
        watch.isDNSProtected = settings.dnsProtectionEnabled
        watch.sinkhole = settings.dnsProtectionEnabled ? IPAddress(settings.dnsSinkholeAddress.trimmingCharacters(in: .whitespaces)) : nil
        watch.dnsServers = infrastructureAddresses
        watch.dnsPolicy = { [self] in dnsProxySettings.policy }
        watch.isHoodInstalled = PackageRegistryDirect.isHoodInstalled()
        watch.knownContacts = aiSeenContacts
        return watch
    }

    func refreshSecurityIntelligence(now: Date = Date()) {
        settleMarks(now: now)
        refreshConnections()
        let recent = connectionsToJudge(now: now), window = Array(recent)
        let kinds = Set(settings.alertsIgnoredKinds.compactMap(SecurityAlertKind.init(rawValue:)))
        let hosts = Set(settings.alertsIgnoredHosts)
        let lately = uploads.observe(recent, now: now)
        var result = SecurityAlertEngine.evaluate(connections: window, threatVerdicts: threatVerdicts, uploads: lately,
                                                  ignoredKinds: kinds, ignoredHosts: hosts,
                                                  rules: rules.filter { $0.isEnabled && !$0.lifetime.isExpired(at: now) }, now: now)
        for alert in result where killChainFed[alert.id].map({ alert.occurredAt > $0 }) ?? true {
            killChainFed[alert.id] = alert.occurredAt
            if let chain = killChain.observe(alert, now: now) { stickyAlerts[chain.id] = chain }
        }
        killChainFed = killChainFed.filter { $0.value >= now.addingTimeInterval(-86_400) }
        keepUploads(result.filter { $0.kind == .uploadSpike })
        result.removeAll { $0.kind == .uploadSpike }

        var extras: [SecurityAlert] = []
        let watched = programWatch.findings(in: window, uploads: lately, now: now)
        if !watched.contactKeys.isEmpty {
            aiSeenContacts.formUnion(watched.contactKeys)
            if let json = try? JSONEncoder().encode(aiSeenContacts.sorted()) {
                persist(.setting(StoreKey.aiSeenContacts, String(decoding: json, as: UTF8.self)))
            }
        }
        lastDoHFindings = watched.encryptedDNS
        extras += (watched.tools + watched.newContacts + [watched.aiExport].compactMap(\.self) + watched.encryptedDNS + watched.packageManagers)
        for alert in watched.dnsServers + watched.sinkholedNames where !kinds.contains(alert.kind) && !hosts.contains(alert.entity) { raiseSticky(alert, keepFirstDate: true) }

        if countryWatch.observe(countryWatch.isEmpty ? Array(flows.values) : window, now: now) { persistCountryWatch() }
        extras += countryWatch.findings(connections: window, now: now)

        let shown = settings.hiddenApps.isEmpty ? window : window.filter { !isHidden($0.app) }
        if industrialWatch.observe(industrialWatch.isLearned ? shown : flows.values.filter { !isHidden($0.app) }, now: now) { persistIndustrialWatch() }
        extras += industrialWatch.findings(connections: shown, now: now)

        extras += listenerWatch.findings(now: now)

        extras += UnusualUpload.findings(in: ledger, now: now)

        for drift in flowDNA.observe(window, now: now) {
            let alert = drift.alert(kind: .flowDrift)
            stickyAlerts[alert.id] = alert
        }
        flowDNA.forgetConnections(before: now.addingTimeInterval(-86_400), historyCount: flows.count) { flows[$0] != nil }

        for alert in updateVolumeBaselines(now: now) {
            stickyAlerts[alert.id] = alert
        }

        if let idle = SystemIdleTime.seconds() {
            for hit in presence.observe(connections: window, idleSeconds: idle, at: now) {
                extras.append(SecurityAlert(kind: .unattendedEgress, severity: hit.severity, message: hit.message,
                                            entity: hit.process, appNames: [hit.process], occurredAt: hit.idleWindowEnd))
            }
        }

        var customHit = false
        for c in window {
            guard let rule = customRules.firstMatch(for: c) else { continue }
            let key = "\(rule.id)|\(c.app.name)|\(c.endpoint.displayHost)"
            if customFed[key].map({ $0 >= c.lastSeen }) ?? false { continue }
            customFed[key] = c.lastSeen
            customRules.recordHit(ruleID: rule.id, at: c.lastSeen)
            customHit = true
            let alert = SecurityAlert(kind: .custom, severity: rule.severity,
                                      message: "\(rule.title): \(c.app.name) → \(c.endpoint.displayHost) (\(Localization.inEnglish { rule.phrase }))",
                                      entity: c.endpoint.displayHost, appNames: [c.app.name], occurredAt: c.lastSeen)
            stickyAlerts[alert.id] = alert
        }
        if customHit { persistCustomRules() }
        customFed = customFed.filter { $0.value >= now.addingTimeInterval(-86_400) }

        let attacks = refreshAttackPatterns(now: now, ignoredKinds: kinds, ignoredHosts: hosts)

        pollDNSLookups(now: now)
        pollMCPServers(now: now)
        cleanUpKeys(now: now)

        stickyAlerts = stickyAlerts.filter { $0.value.occurredAt >= now.addingTimeInterval(-86_400) }
        let alone = [selfIntegrityAlert, closedChangeAlert].compactMap(\.self)
        result = FindingFeed.kept([.init(result, isAsked: false), .init(extras), .init(attacks, isAsked: false), .init(Array(stickyAlerts.values)), .init(alone)],
                                  ignoredKinds: kinds, ignoredHosts: hosts, clearedAt: settings.alertsClearedAt) {
            alertFeedback.isSuppressed(kind: $0.kind, entity: $0.entity)
        }
        result.append(contentsOf: pausedProgramFindings())
        result = applyDetectionPriorities(SecurityAlert.uniqued(result))
        result.sort { ($0.severity, $0.occurredAt, $0.id) > ($1.severity, $1.occurredAt, $1.id) }
        actOnNewCriticals(result, connections: window, now: now)
        reactToFindings(result, now: now)
        recordFindings(result, now: now)
        if result != securityAlerts {
            securityAlerts = result
        }
        let fatigue = AlertFatigue.analyze(alerts: result, now: now)
        if fatigue != alertFatigue { alertFatigue = fatigue }
        securityAudit = AuditEngine.evaluate(alerts: result, connections: window, posture: auditPosture(now: now), now: now)
        privacyScore = PrivacyScoreEngine.evaluate(connections: window, alerts: result,
                                                   resolvedHosts: resolvedHosts)
        resolveMissingHosts(window: connectionsSince(now.addingTimeInterval(-86_400)))
    }

    func persistCountryWatch() {
        guard let json = try? JSONEncoder().encode(countryWatch) else { return }
        persist(.setting(StoreKey.programCountries, String(decoding: json, as: UTF8.self)))
    }

    func persistIndustrialWatch() {
        guard let json = try? JSONEncoder().encode(industrialWatch) else { return }
        persist(.setting(StoreKey.programIndustrial, String(decoding: json, as: UTF8.self)))
    }

    private func keepUploads(_ found: [SecurityAlert]) {
        for alert in found {
            if let kept = stickyAlerts[alert.id], !FindingFeed.takesPlace(alert, of: kept, clearedAt: settings.alertsClearedAt) { continue }
            stickyAlerts[alert.id] = alert
        }
    }

    func auditPosture(now: Date) -> AuditPosture {
        AuditPosture(status: status, monitorOnly: monitorOnly, paused: pause != nil, lockdown: lockdown, mode: mode,
                     incomingDefault: activeProfile?.incomingDefault ?? .allow,
                     enabledBlocklists: blocklists.filter(\.isEnabled).count,
                     staleBlocklistNames: blocklists.filter { $0.isEnabled && BlocklistDownload.isStale($0, now: now) }.map(\.name),
                     settingsLocked: settings.settingsEditingProtected,
                     rules: rules.filter { !$0.lifetime.isExpired(at: now) }, unansweredAlerts: pendingAlerts.count,
                     ruleReview: lastRuleReview(),
                     syslogHost: features.syslog ? syslogTarget?.host : nil, syslogTransport: settings.syslogTransport,
                     dnsProtection: features.dnsProtection
                        ? DNSProtectionAudit(proxyActive: dnsProxyState == .active, systemBypassed: dnsBypassed,
                                             dohFindings: lastDoHFindings) : nil)
    }

    func lastRuleReview() -> RuleReview {
        let existing = Set(rules.map(\.id))
        let found = (lastRuleSuggestions ?? ruleSuggestions).filter { existing.contains($0.ruleID) }
        var kinds: [RuleSuggestionKind: Int] = [:]
        for suggestion in found { kinds[suggestion.kind, default: 0] += 1 }
        return RuleReview(rules: Set(found.map(\.ruleID)).count,
                          findings: kinds.sorted { ($0.value, $1.key.tag) > ($1.value, $0.key.tag) }.map { "\($0.key.tag) \($0.value)" })
    }

    func persistHandledCriticals() {
        guard let json = try? JSONEncoder().encode(handledCriticals) else { return }
        persist(.setting(StoreKey.handledCriticalAlerts, String(decoding: json, as: UTF8.self)))
    }

    private func actOnNewCriticals(_ alerts: [SecurityAlert], connections: [Connection], now: Date) {
        let criticals = FindingFeed.Criticals(alerts, handled: handledCriticals, now: now), fresh = criticals.new
        if criticals.handled != handledCriticals {
            handledCriticals = criticals.handled
            persistHandledCriticals()
        }
        guard !fresh.isEmpty else { return }
        keepLateEvidence(for: fresh, connections: connections, now: now)
        if settings.autoLockdownOnCritical, !lockdown, criticals.mayLockDown { setLockdown(true) }
        notifyThreats(fresh)
        dispatchWebhooks(for: fresh, now: now)
    }

    static let volumeCatchUpBuckets = 15

    func updateVolumeBaselines(now: Date) -> [SecurityAlert] {
        guard settings.volumeBaselineEnabled else { return [] }
        let step = TrafficResolution.minute.rawValue
        let completed = TrafficLedger.bucketStart(now, .minute) - step
        if baselineLastBucket > completed + step { baselineLastBucket = completed - step }
        guard completed > baselineLastBucket else { return [] }
        let from = max(baselineLastBucket + step, completed - (Self.volumeCatchUpBuckets - 1) * step)
        let minutes = Array(stride(from: from, through: completed, by: step))
        let pass = VolumePass(minutes: minutes.map { start in
            Dictionary(ledger.bucketApps(.minute, start: start).map { appID in
                let cell = ledger.cell(.minute, start: start, appID: appID)
                return (appID, Double(cell.bytesIn &+ cell.bytesOut))
            }, uniquingKeysWith: { first, _ in first })
        }, baselines: volumeBaselines, told: volumeDeviationAlerted)
        volumeBaselines = pass.baselines
        volumeDeviationAlerted = pass.told
        baselineLastBucket = completed
        persistVolumeBaselines()
        return pass.raised.map { volumeAlert($0, minute: minutes[$0.minute]) }
    }

    private func volumeAlert(_ raised: VolumePass.Raised, minute: Int) -> SecurityAlert {
        let name = ledger.apps[raised.appID]?.name ?? raised.appID, volume = raised.bytes, z = raised.deviation
        return SecurityAlert(kind: .volumeDeviation, severity: .warning,
            message: stored("Volume deviation: \(name) moved \(Localization.inEnglish { Formatting.bytes(UInt64(clamping: Int(volume))) }) in one minute, \(String(format: "%.1f", z))σ above its own learned baseline (\(Formatting.bytes(UInt64(clamping: Int(raised.usual)))))"),
            entity: "app:\(name)", appNames: [name],
            occurredAt: Date(timeIntervalSince1970: TimeInterval(minute + TrafficResolution.minute.rawValue)))
    }

    private func persistVolumeBaselines() {
        let state = VolumeBaselineState(baselines: volumeBaselines, lastBucket: baselineLastBucket)
        if let text = state.saved { persist(.setting(StoreKey.volumeBaselines, text)) }
    }

    @discardableResult public func checkThisMac() -> Task<Void, Never>? {
        guard !macCheckRunning, let reader = macReader else { return nil }
        macCheckRunning = true
        let scanner = listeningScanner
        return Task { [weak self] in
            let sockets = await scanner?()
            let (settings, checkup) = await Task.detached(priority: .userInitiated) { reader(sockets) }.value
            guard let self else { return }
            let now = self.clock()
            let exposure = MacExposureEngine.evaluate(settings: settings, sockets: sockets, posture: self.macExposurePosture(now: now)) {
                self.evaluate($0, now: now)
            }
            self.macCheck = MacCheck(exposure: exposure, checkup: checkup, checkedAt: now)
            self.macCheckRunning = false
        }
    }

    func macExposurePosture(now: Date) -> MacExposurePosture {
        MacExposurePosture(isEnforcing: status == .active && !monitorOnly && pause == nil,
                           deniesIncoming: lockdown || activeProfile?.incomingDefault == .deny,
                           onUnknownNetwork: ProfileSwitcher.isUnknown(network, profiles: profiles, networks: profileNetworks),
                           interface: network.interfaces.first ?? .wifi)
    }

    public func showThisMacInAudit() {
        auditRequested = true
        navigate(to: .alerts)
    }

    func resolveMissingHosts(window: ConnectionList) {
        let unnamed = window.compactMap { c -> (ip: String, bytes: UInt64)? in
            guard c.endpoint.host == nil, c.direction == .outgoing, !c.endpoint.ip.isEmpty, c.endpoint.geo?.isLocal != true, c.endpoint.onLocalSubnet != true,
                  resolvedHosts[c.endpoint.ip] == nil, !namesInFlight.contains(c.endpoint.ip), IPAddress(c.endpoint.ip)?.isLocalNetwork != true else { return nil }
            return (c.endpoint.ip, c.bytesSent + c.bytesReceived)
        }
        let bytes = Dictionary(unnamed.map { ($0.ip, $0.bytes) }, uniquingKeysWith: +)
        let queue = bytes.sorted { $0.value > $1.value }.prefix(24).map(\.key)
        guard !queue.isEmpty else { return }
        namesInFlight.formUnion(queue)
        Task { @MainActor [weak self] in
            var index = 0
            while index < queue.count, let self {
                let chunk = Array(queue[index..<min(index + 6, queue.count)])
                index += 6
                await withTaskGroup(of: (String, ReverseDNS.Lookup).self) { group in
                    for ip in chunk { group.addTask { (ip, await ReverseDNS.lookupUnlessBusy(ip: ip)) } }
                    for await (ip, lookup) in group {
                        if case .answered(let name) = lookup { self.resolvedHosts[ip] = name ?? "" }
                        self.namesInFlight.remove(ip)
                    }
                }
            }
        }
    }

    public func hostName(for endpoint: Endpoint) -> String {
        if let host = endpoint.host { return host }
        if let name = resolvedHosts[endpoint.ip], !name.isEmpty { return name }
        return endpoint.ip
    }

    public var securityAlertCount: Int { openSecurityAlerts.count }


    public func ignoreSecurityAlert(_ alert: SecurityAlert, byKind: Bool = false) {
        updateSettings { s in
            if (byKind || alert.entity.hasPrefix("app:")) {
                if !s.alertsIgnoredKinds.contains(alert.kind.rawValue) { s.alertsIgnoredKinds.append(alert.kind.rawValue) }
            } else if !s.alertsIgnoredHosts.contains(alert.entity) {
                s.alertsIgnoredHosts.append(alert.entity)
            }
        }
        refreshSecurityIntelligence()
    }

    public var ignoredSecurityAlerts: [String] { settings.alertsIgnoredKinds + settings.alertsIgnoredHosts }

    public func restoreAllIgnoredSecurityAlerts() {
        updateSettings { s in s.alertsIgnoredKinds = []; s.alertsIgnoredHosts = [] }
        refreshSecurityIntelligence()
    }

    public func clearAlerts(now: Date = Date()) {
        updateSettings { s in s.alertsClearedAt = now }
        refreshSecurityIntelligence()
    }


    public func markSecurityAlertSafe(_ alert: SecurityAlert, now: Date = Date()) {
        alertFeedback.mark(alert, at: now)
        persistAlertFeedback()
        refreshSecurityIntelligence()
    }

    public func unmarkSecurityAlert(kind: String, entity: String) {
        alertFeedback.unmark(kind: kind, entity: entity)
        persistAlertFeedback()
        refreshSecurityIntelligence()
    }

    public func clearAllAlertMarks() {
        alertFeedback = AlertFeedbackLedger()
        persistAlertFeedback()
        refreshSecurityIntelligence()
    }

    func persistAlertFeedback() {
        if let text = alertFeedback.saved { persist(.setting(StoreKey.alertFeedback, text)) }
    }


    public func addCustomRule(_ rule: CustomAlertRule) throws {
        var set = customRules
        try set.add(rule)
        replaceCustomRules(set)
    }

    public func updateCustomRule(_ rule: CustomAlertRule) throws {
        var set = customRules
        try set.replace(rule)
        replaceCustomRules(set)
    }

    public func removeCustomRule(id: UUID) {
        var set = customRules
        set.remove(id: id)
        replaceCustomRules(set)
    }

    public func setCustomRuleEnabled(id: UUID, _ enabled: Bool) {
        var set = customRules
        set.setEnabled(id, enabled)
        replaceCustomRules(set)
    }

    @discardableResult
    public func importCustomRulesJSON(_ text: String) -> (added: Int, dropped: [String]) {
        let (rules, dropped) = CustomAlertRuleJSON.importRules(text, upTo: CustomAlertRuleJSON.maxBytes)
        let (added, refused) = addCustomRules(rules)
        return (added, dropped + refused)
    }

    @discardableResult
    public func importCustomRules(file: Data, isSigma: Bool) -> (added: Int, dropped: [String]) {
        do {
            guard isSigma else { return importCustomRulesJSON(try CustomRuleFile.text(file, upTo: CustomAlertRuleJSON.maxBytes)) }
            let results = try SigmaImport.convertFile(file)
            let (added, refused) = addCustomRules(results.flatMap(\.rules))
            return (added, results.flatMap(\.warnings) + refused)
        } catch { return (0, ["\(error)"]) }
    }

    private func addCustomRules(_ rules: [CustomAlertRule]) -> (added: Int, refused: [String]) {
        var set = customRules
        let result = set.add(contentsOf: rules)
        if result.added > 0 { replaceCustomRules(set) }
        return result
    }

    public func exportCustomRulesJSON() throws -> String {
        try CustomAlertRuleJSON.file(customRules.rules)
    }

    private func replaceCustomRules(_ set: CustomAlertRuleSet) {
        customRules = set
        persistCustomRules()
        refreshSecurityIntelligence()
    }

    public func replaceCustomRulesFromEditor(_ set: CustomAlertRuleSet) { replaceCustomRules(set) }

    func persistCustomRules() {
        guard let json = try? CustomAlertRuleJSON.exportRules(customRules.rules) else { return }
        persist(.setting(StoreKey.customAlertRules, json))
    }


    public func blockSecurityAlert(_ alert: SecurityAlert) {
        guard let host = alert.blockableHost else { return }
        blockHost(host)
    }

    public func blockSecurityAlertTemporarily(_ alert: SecurityAlert, hours: Int = 24) {
        guard let host = alert.blockableHost else { return }
        blockHost(host, lifetime: .until(Date().addingTimeInterval(TimeInterval(hours) * 3_600)))
    }

    public func alertBlock(_ alert: SecurityAlert, now: Date = Date()) -> Rule? {
        guard let host = alert.blockableHost else { return nil }
        let server = serverMatcher(for: host)
        return rules.first {
            $0.action == .deny && $0.isEnabled && $0.condition.app == .any && $0.condition.server == server && !$0.lifetime.isExpired(at: now)
        }
    }

    @discardableResult
    public func blockHost(_ host: String, lifetime: RuleLifetime = .forever, unapproved: Bool = false) -> Rule? {
        block(serverMatcher(for: host), lifetime: lifetime, unapproved: unapproved)
    }

    @discardableResult
    func block(_ server: ServerMatcher, lifetime: RuleLifetime, unapproved: Bool, now: Date = Date()) -> Rule? {
        guard let g = defaultGroup else { return nil }
        let cond = RuleCondition(app: .any, server: server, port: .any, transport: .any, direction: .outgoing)
        let equal = rules.filter { $0.action == .deny && $0.isEnabled && $0.condition == cond && !$0.lifetime.isExpired(at: now) }
        if let existing = equal.first(where: { !unapproved || $0.isUnapproved || $0.goesFirst || !Self.isLonger(lifetime, than: $0.lifetime) }) {
            putFirst(existing)
            guard var upgraded = rule(id: existing.id), Self.isLonger(lifetime, than: existing.lifetime) else { return rule(id: existing.id) }
            upgraded.lifetime = lifetime
            upgraded.isUnapproved = existing.isUnapproved && unapproved
            updateRule(upgraded)
            if !upgraded.goesFirst { placeOnTop(rule(id: existing.id)) }
            return rule(id: existing.id)
        }
        var rule = Rule(action: .deny, condition: cond, createdAt: now, lifetime: lifetime, groupID: g.id, isUnapproved: unapproved)
        rule.isAutomaticBlock = unapproved ? true : nil
        let added = addRule(rule)
        placeOnTop(added)
        return added
    }

    private static func isLonger(_ new: RuleLifetime, than old: RuleLifetime) -> Bool {
        switch (new, old) {
        case (.forever, _): old != .forever
        case (.until(let newEnd), .until(let oldEnd)): newEnd > oldEnd
        default: false
        }
    }

    func isDecidingBlock(_ block: Rule) -> Bool {
        guard enforcedRules.first(where: { $0.id == block.id })?.isEnabled == true else { return false }
        guard let order = evaluationOrder else { return true }
        let allows = Set(enforcedRules.filter { $0.isEnabled && $0.action == .allow }.map(\.id))
        return !order.prefix { $0 != block.id }.contains(where: allows.contains)
    }

    func putFirst(_ block: Rule) {
        guard block.isUnapproved, !block.goesFirst else { return }
        var marked = block
        marked.isAutomaticBlock = true
        updateRule(marked, by: .app)
        placeOnTop(rule(id: block.id))
    }

    func serverMatcher(for host: String) -> ServerMatcher {
        if let known = connections.first(where: { $0.endpoint.displayHost == host })?.endpoint.host {
            return .host(known)
        }
        if let cidr = CIDR(host) { return .cidr(cidr) }
        return .domain(DomainName.baseDomain(of: host))
    }

    public func rebaselineFlowDNA(_ process: String) {
        guard flowDNA.rebaseline(process: process) else { return }
        refreshSecurityIntelligence()
    }

    public func showSecurityAlertInMonitor(_ alert: SecurityAlert) {
        navigate(to: .networkMonitor, search: alert.entity.hasPrefix("app:") ? String(alert.entity.dropFirst(4)) : alert.entity)
    }


    public func askAIAbout(alert: SecurityAlert, id: String) {
        askSecurityAI(id: id, facts: Self.securityAlertFacts(alert, verdicts: threatVerdicts))
    }

    public func askAIForAudit() {
        guard let audit = securityAudit else { return }
        askSecurityAI(id: "security-audit", facts: auditFacts(audit))
    }

    private func auditFacts(_ audit: SecurityAudit) -> String {
        var lines = [
            "Security audit score: \(audit.score)/100: protection \(audit.postureScore) of 85, findings of the last 24 hours \(audit.findingsScore) (range -40 to +15).",
            "Critical alerts: \(audit.critical), warnings: \(audit.warning), findings fully blocked by the firewall: \(audit.blockedFindings).",
        ]
        for line in audit.posture {
            lines.append("Protection, \(line.title): \(line.detail)" + (line.maxPoints > 0 ? ", \(Int(line.points)) of \(Int(line.maxPoints)) points." : ", no points."))
        }
        for (kind, count) in audit.alertCounts.sorted(by: { $0.value > $1.value }) { lines.append("\(kind.title): \(count)") }
        return lines.joined(separator: "\n") + "\n" + securityAlerts.prefix(8).map(\.message).joined(separator: "\n")
    }

    private func askSecurityAI(id: String, facts: @autoclosure () -> String) {
        askAI(id: id, facts: facts(), system: """
            You are a security assistant inside eNGF, a personal firewall. Given the detected findings, \
            give a short prioritised assessment: what looks genuinely risky, what is probably benign, and \
            the two or three concrete next steps a careful user should take. Plain language, no preamble. \
            End with exactly one final line of this form, naming the single best action for the user: \
            RECOMMENDATION: block | allow | monitor | log | none
            """)
    }

    private static func securityAlertFacts(_ a: SecurityAlert, verdicts: [String: ThreatIntelVerdict]) -> String {
        var lines = [
            "Finding: \(a.kind.title): \(a.message)",
            "Severity: \(a.severity.rawValue)",
            "Applications involved: \(a.appNames.isEmpty ? "unknown" : a.appNames.joined(separator: ", "))",
        ]
        if let verdict = verdicts[a.entity] {
            lines.append("Reputation (\(verdict.provider.title)): \(verdict.status.rawValue), \(verdict.detail)")
        }
        return lines.joined(separator: "\n")
    }
}
