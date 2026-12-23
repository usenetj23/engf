import Foundation
import ENGFCore

extension AppModel {

    func refreshSecurityIntelligence(now: Date = Date()) {
        refreshConnections()
        let window = Array(connectionsSince(now.addingTimeInterval(-86_400)))
        let kinds = Set(settings.alertsIgnoredKinds.compactMap(SecurityAlertKind.init(rawValue:)))
        let hosts = Set(settings.alertsIgnoredHosts)
        let lately = uploads.observe(window, now: now)
        uploads.forget(historyCount: flows.count) { flows[$0] != nil }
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
        func allowed(_ kind: SecurityAlertKind, _ entity: String) -> Bool {
            !kinds.contains(kind) && !hosts.contains(entity)
        }
        let outgoing = window.filter { $0.direction == .outgoing && !$0.endpoint.ip.isEmpty }

        struct DualUse { var hit: SuspiciousProcessHit?; var hosts: Set<String> = []; var last = Date.distantPast }
        var dual: [String: DualUse] = [:]
        for c in outgoing {
            guard let hit = SuspiciousProcesses.verdict(for: c.app) else { continue }
            var d = dual[c.app.name] ?? DualUse(hit: hit)
            d.hit = hit; d.hosts.insert(c.endpoint.displayHost); d.last = max(d.last, c.lastSeen)
            dual[c.app.name] = d
        }
        for (process, d) in dual where allowed(.dualUse, process) {
            guard let hit = d.hit else { continue }
            extras.append(SecurityAlert(kind: .dualUse, severity: hit.severity,
                                        message: hit.message(against: d.hosts.sorted().prefix(3).joined(separator: ", ")),
                                        entity: process, appNames: [process], occurredAt: d.last))
        }

        let (fresh, aiKeys) = AIWatch.firstContacts(connections: outgoing, previous: aiSeenContacts)
        if aiKeys != aiSeenContacts {
            aiSeenContacts = aiKeys
            if let json = try? JSONEncoder().encode(aiKeys.sorted()) {
                persist(.setting(StoreKey.aiSeenContacts, String(decoding: json, as: UTF8.self)))
            }
        }
        for n in fresh where allowed(.shadowAI, n.process) {
            extras.append(SecurityAlert(kind: .shadowAI, severity: .info, message: n.message,
                                        entity: n.process, appNames: [n.process], occurredAt: n.firstSeen))
        }
        if let volume = AIWatch.uploadVolume(outgoing, lately: lately), volume.bytesOut >= 50_000_000,
           allowed(.aiSpike, "ai-services") {
            extras.append(SecurityAlert(kind: .aiSpike, severity: .warning, message: volume.message,
                                        entity: "ai-services", appNames: volume.providers, occurredAt: now))
        }

        if countryWatch.observe(countryWatch.isEmpty ? Array(flows.values) : window, now: now) { persistCountryWatch() }
        extras += countryWatch.findings(connections: window, now: now).filter { allowed($0.kind, $0.entity) }

        for drift in flowDNA.observe(window, now: now) {
            let alert = drift.alert(kind: .flowDrift)
            stickyAlerts[alert.id] = alert
        }
        flowDNA.forgetConnections(before: now.addingTimeInterval(-86_400), historyCount: flows.count) { flows[$0] != nil }

        for alert in updateVolumeBaselines(now: now) {
            stickyAlerts[alert.id] = alert
        }

        if let idle = SystemIdleTime.seconds() {
            for hit in presence.observe(connections: window, idleSeconds: idle, at: now) where allowed(.unattendedEgress, hit.process) {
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
                                      message: "\(rule.title): \(c.app.name) → \(c.endpoint.displayHost) (\(rule.phrase))",
                                      entity: c.endpoint.displayHost, appNames: [c.app.name], occurredAt: c.lastSeen)
            stickyAlerts[alert.id] = alert
        }
        if customHit { persistCustomRules() }
        customFed = customFed.filter { $0.value >= now.addingTimeInterval(-86_400) }

        extras += refreshAttackPatterns(now: now, ignoredKinds: kinds, ignoredHosts: hosts)

        lastDoHFindings = AppDoH.findings(connections: window, ownBundleID: FilterIPC.appBundleID,
                                          updated: settings.updatesDoHList ? dohListDomains : [],
                                          dnsProtectionOn: settings.dnsProtectionEnabled)
        for alert in lastDoHFindings where allowed(alert.kind, alert.entity) {
            extras.append(alert)
        }

        for alert in PackageRegistryDirect.findings(connections: window, isHoodInstalled: PackageRegistryDirect.isHoodInstalled())
        where allowed(alert.kind, alert.entity) {
            extras.append(alert)
        }

        for alert in DirectDNS.findings(connections: window, knownServers: infrastructureAddresses,
                                        ownBundleID: FilterIPC.appBundleID, now: now) where allowed(alert.kind, alert.entity) {
            raiseSticky(alert, keepFirstDate: true)
        }

        if settings.dnsProtectionEnabled {
            let sinkhole = IPAddress(settings.dnsSinkholeAddress.trimmingCharacters(in: .whitespaces))
            for alert in SinkholedName.findings(connections: window, sinkhole: sinkhole, policy: { dnsProxySettings.policy })
            where allowed(alert.kind, alert.entity) {
                raiseSticky(alert, keepFirstDate: true)
            }
        }

        pollDNSLookups(now: now)
        pollMCPServers(now: now)

        stickyAlerts = stickyAlerts.filter { $0.value.occurredAt >= now.addingTimeInterval(-86_400) }
        result.append(contentsOf: extras)
        result.append(contentsOf: stickyAlerts.values.filter { allowed($0.kind, $0.entity) })
        if let selfAlert = selfIntegrityAlert, allowed(selfAlert.kind, selfAlert.entity) { result.append(selfAlert) }
        if let closed = closedChangeAlert, allowed(closed.kind, closed.entity) { result.append(closed) }
        if let cleared = settings.alertsClearedAt {
            result.removeAll { $0.occurredAt <= cleared }
        }
        result.removeAll { alertFeedback.isSuppressed(kind: $0.kind, entity: $0.entity) }
        result.removeAll { kinds.contains($0.kind) }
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

    private func keepUploads(_ found: [SecurityAlert]) {
        for alert in found {
            if let kept = stickyAlerts[alert.id], kept.occurredAt > settings.alertsClearedAt ?? .distantPast,
               (kept.severity, kept.bytes ?? 0) > (alert.severity, alert.bytes ?? 0) { continue }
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

    private func actOnNewCriticals(_ alerts: [SecurityAlert], connections: [Connection], now: Date) {
        let shown = Set(alerts.map(\.id))
        let kept = handledCriticals.filter { $0.value >= now.addingTimeInterval(-86_400) || shown.contains($0.key) }
        let fresh = alerts.filter { $0.severity == .critical && kept[$0.id] == nil }
        var handled = kept
        for alert in fresh { handled[alert.id] = now }
        if handled != handledCriticals {
            handledCriticals = handled
            if let json = try? JSONEncoder().encode(handled) {
                persist(.setting(StoreKey.handledCriticalAlerts, String(decoding: json, as: UTF8.self)))
            }
        }
        guard !fresh.isEmpty else { return }
        keepLateEvidence(for: fresh, connections: connections, now: now)
        if settings.autoLockdownOnCritical, !lockdown, fresh.contains(where: { $0.kind != .selfIntegrity }) { setLockdown(true) }
        notifyThreats(fresh)
        dispatchWebhooks(for: fresh, now: now)
    }

    static let volumeCatchUpBuckets = 15
    static let volumeBaselineFloor = 1.0

    func updateVolumeBaselines(now: Date) -> [SecurityAlert] {
        guard settings.volumeBaselineEnabled else { return [] }
        let step = TrafficResolution.minute.rawValue
        let completed = TrafficLedger.bucketStart(now, .minute) - step
        guard completed > baselineLastBucket else { return [] }
        let from = max(baselineLastBucket + step, completed - (Self.volumeCatchUpBuckets - 1) * step)
        var alerts: [SecurityAlert] = []
        var t = from
        while t <= completed {
            let present = Set(ledger.bucketApps(.minute, start: t))
            for appID in present.sorted() {
                let cell = ledger.cell(.minute, start: t, appID: appID)
                if let alert = foldVolume(appID, bucketStart: t, volume: Double(cell.bytesIn &+ cell.bytesOut)) {
                    alerts.append(alert)
                }
            }
            for appID in volumeBaselines.keys.filter({ !present.contains($0) }).sorted() {
                if let alert = foldVolume(appID, bucketStart: t, volume: 0) { alerts.append(alert) }
            }
            t += step
        }
        baselineLastBucket = completed
        volumeBaselines = volumeBaselines.filter { $0.value.mean >= Self.volumeBaselineFloor }
        persistVolumeBaselines()
        return alerts
    }

    private func foldVolume(_ appID: String, bucketStart: Int, volume: Double) -> SecurityAlert? {
        var baseline = volumeBaselines[appID] ?? TrafficBaseline()
        var alert: SecurityAlert?
        if let z = baseline.deviation(bytes: volume) {
            if !volumeDeviationAlerted.contains(appID) {
                volumeDeviationAlerted.insert(appID)
                let name = ledger.apps[appID]?.name ?? appID
                alert = SecurityAlert(kind: .volumeDeviation, severity: .warning,
                    message: "Volume deviation: \(name) moved \(Formatting.bytes(UInt64(clamping: Int(volume)))) in one minute, \(String(format: "%.1f", z))σ above its own learned baseline (\(Formatting.bytes(UInt64(clamping: Int(baseline.mean)))))",
                    entity: "app:\(name)", appNames: [name],
                    occurredAt: Date(timeIntervalSince1970: TimeInterval(bucketStart + TrafficResolution.minute.rawValue)))
            }
        } else {
            volumeDeviationAlerted.remove(appID)
        }
        baseline.observe(bytes: volume)
        volumeBaselines[appID] = baseline
        return alert
    }

    private func persistVolumeBaselines() {
        let state = VolumeBaselineState(baselines: volumeBaselines, lastBucket: baselineLastBucket)
        if let json = try? JSONEncoder().encode(state) {
            persist(.setting(StoreKey.volumeBaselines, String(decoding: json, as: UTF8.self)))
        }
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
            let exposure = MacExposureEngine.evaluate(settings: settings, sockets: sockets ?? [], posture: self.macExposurePosture(now: now)) {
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
        if let json = try? JSONEncoder().encode(alertFeedback) {
            persist(.setting(StoreKey.alertFeedback, String(decoding: json, as: UTF8.self)))
        }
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
        let (rules, dropped) = CustomAlertRuleJSON.importRules(text)
        var set = customRules
        var added = 0
        var refused = dropped
        for rule in rules {
            if set.containsEquivalent(of: rule) { refused.append("\(rule.title): already present"); continue }
            if (try? set.add(rule)) != nil { added += 1 }
        }
        replaceCustomRules(set)
        return (added, refused)
    }

    @discardableResult
    public func importSigmaFile(_ text: String) -> (added: Int, warnings: [String]) {
        var added = 0
        var warnings: [String] = []
        var set = customRules
        do {
            for result in try SigmaImport.convertFile(text) {
                warnings.append(contentsOf: result.warnings)
                for rule in result.rules where !set.containsEquivalent(of: rule) && (try? set.add(rule)) != nil { added += 1 }
            }
        } catch {
            warnings.append("\(error)")
        }
        replaceCustomRules(set)
        return (added, warnings)
    }

    public func exportCustomRulesJSON() throws -> String {
        try CustomAlertRuleJSON.exportRules(customRules.rules)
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

    private func serverMatcher(for host: String) -> ServerMatcher {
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
        var lines = [
            "Security audit score: \(audit.score)/100: protection \(audit.postureScore) of 85, findings of the last 24 hours \(audit.findingsScore) (range -40 to +15).",
            "Critical alerts: \(audit.critical), warnings: \(audit.warning), findings fully blocked by the firewall: \(audit.blockedFindings).",
        ]
        for line in audit.posture {
            lines.append("Protection, \(line.title): \(line.detail)" + (line.maxPoints > 0 ? ", \(Int(line.points)) of \(Int(line.maxPoints)) points." : ", no points."))
        }
        for (kind, count) in audit.alertCounts.sorted(by: { $0.value > $1.value }) { lines.append("\(kind.title): \(count)") }
        askSecurityAI(id: "security-audit", facts: lines.joined(separator: "\n") + "\n" + securityAlerts.prefix(8).map(\.message).joined(separator: "\n"))
    }

    private func askSecurityAI(id: String, facts: String) {
        askAI(id: id, facts: facts, system: """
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
