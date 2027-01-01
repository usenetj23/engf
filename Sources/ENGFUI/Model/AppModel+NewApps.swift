import Foundation
import ENGFCore

extension AppModel {
    static let newAppCategory = "newApp"
    static let watchNote = RuleMark.watched.note
    static let holdNote = RuleMark.held.note
    static let reportNote = RuleMark.reported.note

    func persistNewApps() {
        guard let json = try? JSONEncoder().encode(newApps) else { return }
        persist(.setting(StoreKey.newApps, String(decoding: json, as: UTF8.self)))
    }

    func forgetNewApps() {
        let held = isSettingsLocked ? Set(newApps.watches.filter { willBeHeld($0) || rule(id: $0.ruleID)?.action == .deny }.map(\.id)) : []
        let ids = newApps.watches.filter { !held.contains($0.id) }.compactMap(\.ruleID)
        newApps.historyBegins(at: clock(), keeping: held)
        selectedNewAppID = nil
        persistNewApps()
        deleteRules(ids, by: .app)
    }

    private var holdsNewApps: Bool { settings.newAppsHeld && settings.newAppReportDays > 0 }

    private func willBeHeld(_ watch: NewAppWatch) -> Bool { holdsNewApps && !watch.isReady }


    func watchIfNew(_ app: AppIdentity, since: Date) {
        guard isLoaded, settings.newAppReportDays > 0, ledger.apps[app.id] == nil, newApps[app.id] == nil,
              app.signing.kind != .appleSystem, app.id != AppIdentity.kernel.id, !isHidden(app),
              !SharedInfrastructure.isOwnTraffic(app), newApps.isNew(at: clock(), installed: { NewAppLedger.installed(app) }) else { return }
        guard beginWatch(app, from: min(since, clock()), days: settings.newAppReportDays) else { noteTooManyNewApps(app); return }
        letThroughWhileWatched(app)
    }

    private func noteTooManyNewApps(_ app: AppIdentity) {
        let now = clock()
        guard settings.notificationsEnabled, Due.isDue(newAppsFullNoted, every: 86_400, now: now) else { return }
        newAppsFullNoted = now
        postNotification(tr("Too many new applications"), tr("\(app.name) and any after it are not watched until a report in Quarantine is ready."), Self.newAppCategory)
    }

    public func canWatch(_ app: AppIdentity) -> Bool { newApps[app.id] == nil && !isHidden(app) }

    public func watch(_ app: AppIdentity, days: Int) {
        guard canWatch(app) else { return }
        guard beginWatch(app, from: clock(), days: days) else {
            fail(tr("Too many applications are watched"), tr("Stop watching some of those in Quarantine first."))
            return
        }
        let known = flows.values.filter { $0.app.id == app.id }.map { ($0.id, NewAppWatch.Counts($0)) }
        guard !known.isEmpty else { return }
        newApps.update(app.id) { $0.before = Dictionary(known, uniquingKeysWith: { first, _ in first }) }
        persistNewApps()
    }

    @discardableResult
    private func beginWatch(_ app: AppIdentity, from start: Date, days: Int) -> Bool {
        guard newApps.watch(app, from: start, days: days) else { return false }
        persistNewApps()
        return true
    }

    private func letThroughWhileWatched(_ app: AppIdentity) {
        guard settings.newAppsLetThrough, let watch = newApps[app.id],
              !rules.contains(where: { $0.isEnabled && $0.appRef?.matches(app) == true }) else { return }
        let request = Self.anyServer(for: app)
        guard let place = placeLettingThrough(request) else { return }
        guard let rule = addNewAppRule(.allow, for: app, notes: Self.watchNote, lifetime: .until(watch.ends)) else { return }
        if let above = place.above { moveInOrder([rule.id], before: above, separator: place.section, by: .app) }
        if isTopToBottom, let order = evaluationOrder, let index = order.firstIndex(of: rule.id), blocksSomething(in: order[index...].dropFirst()) {
            deleteRules([rule.id], by: .app)
            return
        }
        newApps.update(app.id) { $0.ruleID = rule.id }
        persistNewApps()
    }

    private func placeLettingThrough(_ request: ConnectionRequest) -> (above: UUID?, section: UUID?)? {
        guard let order = evaluationOrder, isTopToBottom else { return hidesABlock(from: request, engineAside(for: rulesAsWritten)) ? nil : (nil, nil) }
        guard let decides = evaluateIgnoringPause(request)?.matchedRuleID else { return (nil, nil) }
        guard let rule = rule(id: decides), isForEverything(rule), rule.action != .allow, rule.blocksUnlessAllowed != true, let index = order.firstIndex(of: decides) else { return nil }
        return blocksSomething(in: order[index...].dropFirst()) ? nil : (decides, section(decides))
    }

    private func hidesABlock(from request: ConnectionRequest, _ engine: RuleEngine) -> Bool {
        rules.contains { rule in
            guard rule.isEnabled, !rule.isPriority, rule.condition.server == .any, rule.condition.direction != .incoming,
                  !isForEverything(rule) || rule.blocksUnlessAllowed == true,
                  rule.action != .allow || (rule.scheduledAction ?? .allow) != .allow else { return false }
            if case .single = rule.condition.port { return false }
            return rule.coversHelpers == true || engine.names(rule.condition.app, request.app, action: .deny)
        }
    }

    func endLettingPastBlocks() {
        guard isLoaded else { return }
        let open = newApps.watches.filter { !$0.isReady && rule(id: $0.ruleID)?.action == .allow }
        guard !open.isEmpty else { return }
        let engine = engineAside(for: rulesAsWritten)
        let ended = open.filter { watch in
            guard let own = rule(id: watch.ruleID) else { return false }
            guard isTopToBottom, let order = evaluationOrder else { return hidesABlock(from: Self.anyServer(for: watch.app), engine) }
            guard let index = order.firstIndex(of: own.id) else { return false }
            return blocksSomething(in: order[index...].dropFirst())
        }
        guard !ended.isEmpty else { return }
        for watch in ended { newApps.update(watch.id) { $0.ruleID = nil } }
        persistNewApps()
        deleteRules(ended.compactMap(\.ruleID), by: .app)
    }

    private func blocksSomething(in places: ArraySlice<UUID>) -> Bool {
        places.contains { id in
            if let below = self.rule(id: id) { return below.isEnabled && below.action != .allow && (!isForEverything(below) || below.blocksUnlessAllowed == true) }
            return blocklists.contains { $0.id == id && $0.isEnabled }
        }
    }

    func endLettingNewAppsThrough() {
        let ids = newApps.watches.filter { !$0.isReady }.compactMap(\.ruleID)
        guard !ids.isEmpty else { return }
        for watch in newApps.watches where !watch.isReady { newApps.update(watch.id) { $0.ruleID = nil } }
        persistNewApps()
        deleteRules(ids, by: .app)
    }


    func newAppRulesDeleted(_ ids: Set<UUID>) {
        let touched = newApps.watches.filter { $0.ruleID.map(ids.contains) == true }
        guard !touched.isEmpty else { return }
        for watch in touched { newApps.update(watch.id) { $0.ruleID = nil; if $0.isReady { $0.waitsSince = clock() } } }
        persistNewApps()
    }

    var newAppRuleIDs: Set<UUID> {
        Set(newApps.watches.compactMap(\.ruleID)).union(rules.lazy.filter { $0.mark == .held || $0.mark == .watched }.map(\.id))
    }

    func keepBlocksInEveryProfile() {
        guard newApps.watches.contains(where: { $0.isReady && rule(id: $0.ruleID)?.groupID == NewAppLedger.group.id }) else { return }
        ensureGroupInEveryProfile(NewAppLedger.group)
    }

    func reconcileNewAppRules(answers: Set<UUID> = []) {
        let before = newApps
        let answering = rules.filter { answers.contains($0.id) && $0.mark == .reported }
        for watch in newApps.watches where watch.isReady && rule(id: watch.ruleID) == nil && answering.contains(where: { $0.appRef?.matches(watch.app) == true }) {
            newApps.remove(watch.id)
        }
        var spare: [UUID] = []
        for rule in rules where isMade(rule, as: .held) && isHere(rule.machineID) {
            guard let ref = rule.appRef, !newApps.watches.contains(where: { $0.ruleID == rule.id }) else { continue }
            if let watch = newApps.watches.first(where: { ref.matches($0.app) }) {
                if let own = self.rule(id: watch.ruleID) {
                    let blocks = own.action == .deny && own.isEnabled && own.condition.server == .any && own.condition.port == .any && own.appRef?.matches(watch.app) == true
                    if blocks { spare.append(rule.id); continue }
                    if isMade(own, as: .held) || isMade(own, as: .watched) { spare.append(own.id) }
                }
                newApps.hold(watch.app, since: watch.started, ruleID: rule.id)
                continue
            }
            let seen = flows.values.filter { ref.matches($0.app) }.max { $0.lastSeen < $1.lastSeen }?.app
            guard let app = seen ?? ref.path.map({ AppIdentityResolver().identity(executablePath: $0) }) else { continue }
            newApps.hold(app, since: rule.createdAt.addingTimeInterval(-Double(max(1, settings.newAppReportDays)) * 86_400), ruleID: rule.id)
        }
        for watch in newApps.watches where watch.isReady && watch.ruleID != nil && rule(id: watch.ruleID) == nil {
            let made = hold(watch.app)
            newApps.update(watch.id) { $0.ruleID = made }
        }
        let owned = Set(newApps.watches.compactMap(\.ruleID))
        spare += rules.filter { isMade($0, as: .watched) && isHere($0.machineID) && !owned.contains($0.id) }.map(\.id)
        deleteRules(spare, by: .app)
        keepBlocksInEveryProfile()
        if newApps != before { persistNewApps() }
    }

    private func isMade(_ rule: Rule, as mark: RuleMark) -> Bool {
        guard rule.mark == mark, let ref = rule.appRef else { return false }
        let isHold = mark == .held
        if !isHold { guard case .until = rule.lifetime else { return false } }
        return rule == Rule(id: rule.id, name: rule.name, notes: rule.notes, action: isHold ? .deny : .allow, condition: Self.madeCondition(ref, isHold ? .deny : .allow),
                            isEnabled: rule.isEnabled, createdAt: rule.createdAt, modifiedAt: rule.modifiedAt, lastMatchedAt: rule.lastMatchedAt,
                            matchCount: rule.matchCount, lifetime: isHold ? .forever : rule.lifetime, groupID: isHold ? NewAppLedger.group.id : rule.groupID,
                            sortOrder: rule.sortOrder, isPriority: isHold, isUnapproved: rule.isUnapproved, sectionScheduleID: rule.sectionScheduleID,
                            machineID: rule.machineID)
    }

    private static func madeCondition(_ ref: AppRef, _ action: RuleAction) -> RuleCondition {
        RuleCondition(app: .app(ref), server: .any, port: .any, transport: .any, direction: action == .deny ? .both : .outgoing)
    }

    private func isForEverything(_ rule: Rule) -> Bool {
        var everything = RuleCondition()
        everything.direction = rule.condition.direction
        return rule.condition == everything
    }

    private static func anyServer(for app: AppIdentity) -> ConnectionRequest {
        ConnectionRequest(app: app, endpoint: Endpoint(host: nil, ip: "192.0.2.1", port: 443, transport: .tcp), direction: .outgoing, interface: .wifi)
    }

    private func addNewAppRule(_ action: RuleAction, for app: AppIdentity, notes: String, lifetime: RuleLifetime = .forever) -> Rule? {
        let isHold = notes == Self.holdNote
        if isHold { ensureGroupInEveryProfile(NewAppLedger.group) }
        guard let group = isHold ? self.group(id: NewAppLedger.group.id) : ruleGroup(forNewRuleOf: app) else { return nil }
        var ref = app.ref()
        if isHold { ref.pinnedHash = nil }
        let condition = Self.madeCondition(ref, action)
        var rule = Rule(notes: notes, action: action, condition: condition, createdAt: clock(), lifetime: lifetime, groupID: group.id)
        rule.isPriority = isHold
        if notes == Self.watchNote, !settings.ruleSyncID.isEmpty { rule.machineID = settings.ruleSyncID }
        return addRule(rule)
    }

    private func hold(_ app: AppIdentity) -> UUID? {
        let rule = addNewAppRule(.deny, for: app, notes: Self.holdNote)
        placeOnTop(rule)
        return rule?.id
    }

    private static func belongs(_ app: AppIdentity, to watch: NewAppWatch) -> Bool {
        guard app.id == watch.id else { return false }
        let known = watch.app.signing, other = app.signing
        if app.path == watch.app.path { return true }
        if let hash = known.cdhash, hash == other.cdhash { return true }
        return Self.isSameSigner(known, other)
    }

    private static func isSameSigner(_ a: CodeSigning, _ b: CodeSigning) -> Bool {
        a.isVerified && b.isVerified && a.teamID == b.teamID && (a.teamID != nil || a.kind == b.kind)
    }

    private func current(_ watch: NewAppWatch) -> NewAppWatch {
        let signing = watch.app.signing
        var latest: [String: (app: AppIdentity, seen: Date)] = [:]
        for c in flows.values where Self.belongs(c.app, to: watch) {
            if latest[c.app.path].map({ $0.seen < c.lastSeen }) ?? true { latest[c.app.path] = (c.app, c.lastSeen) }
        }
        if !signing.isVerified, FileManager.default.fileExists(atPath: watch.app.path) { latest = latest.filter { $0.key == watch.app.path } }
        guard let found = latest.values.sorted(by: { $0.seen > $1.seen }).first(where: { FileManager.default.fileExists(atPath: $0.app.path) }) else { return watch }
        var watch = watch
        if found.app.signing != signing, signing.isVerified || found.app.signing.isVerified, !Self.isSameSigner(signing, found.app.signing) { watch.signerChanged = true }
        watch.app = found.app
        return watch
    }

    func isLetThroughWhileWatched(_ alert: PendingAlert) -> Bool {
        guard alert.suspicion == nil, let watch = newApps[alert.app.id], let id = watch.ruleID, !watch.isReady,
              let verdict = evaluate(alert.request) else { return false }
        return verdict.action == .allow && verdict.matchedRuleID == id
    }

    func finishNewAppWatches(now: Date) {
        dropOldReports(now: now)
        let due = newApps.due(at: now)
        guard !due.isEmpty else { return }
        let ready = changeRulesTogether { finish(due.map(current), now: now) }
        persistNewApps()
        guard settings.notificationsEnabled, let first = ready.first else { return }
        postNotification(ready.count == 1 ? tr("\(first.name): report ready") : tr("\(ready.count) reports on new applications ready"),
                         tr("See what connected where in Quarantine, and choose what to allow."), Self.newAppCategory)
    }

    private func finish(_ due: [NewAppWatch], now: Date) -> [AppIdentity] {
        var ready: [AppIdentity] = []
        for watch in due {
            if let id = watch.ruleID { deleteRules([id], by: .app) }
            let isUsed = flows.values.contains { Self.belongs($0.app, to: watch) && $0.lastSeen >= watch.started }
            guard NewAppLedger.isReported(isHeld: holdsNewApps, isUsed: isUsed, isHere: FileManager.default.fileExists(atPath: watch.app.path)) else { newApps.remove(watch.id); continue }
            let held = holdsNewApps ? hold(watch.app) : nil
            newApps.update(watch.id) { $0.app = watch.app; $0.signerChanged = watch.signerChanged; $0.isReady = true; $0.waitsSince = now; $0.ruleID = held }
            ready.append(watch.app)
        }
        return ready
    }

    private func dropOldReports(now: Date) {
        var next = newApps
        guard next.dropOld(at: now) else { return }
        newApps = next
        persistNewApps()
    }

    public func finishWatchNow(_ id: String) {
        newApps.update(id) { $0.ends = min($0.ends, clock()) }
        finishNewAppWatches(now: clock())
    }

    @discardableResult
    public func dismissNewApp(_ id: String) -> Bool {
        guard let watch = newApps[id], !willBeHeld(watch) || permitsChange(by: .user) else { return false }
        if let ruleID = watch.ruleID, let rule = rule(id: ruleID) {
            guard permitsChange(by: .user, raisesProtection: rule.action == .allow) else { return false }
            deleteRules([ruleID], by: .app)
        }
        newApps.remove(id)
        if selectedNewAppID == id { selectedNewAppID = nil }
        persistNewApps()
        return true
    }


    public func newAppReport(_ watch: NewAppWatch) -> NewAppReport {
        let watch = current(watch)
        var program = programFindings(watch)
        let findings = openSecurityAlerts.filter { $0.severity > .info && $0.appNames.contains(watch.app.name) }
        let named = flows.values.filter { $0.app.id == watch.id && $0.lastSeen >= watch.started && $0.id != Self.hiddenFlowID(watch.id) }
        let connections = named.filter { Self.belongs($0.app, to: watch) }
        if watch.signerChanged == true {
            program.facts.insert(.suspicious)
            program.reasons.append(stored("Its signature changed to another developer while it was watched"))
        }
        for path in Set(named.map(\.app)).filter({ !Self.belongs($0, to: watch) }).map(\.path).sorted().prefix(3) {
            program.facts.insert(.suspicious)
            program.reasons.append(stored("Another program uses the same identifier: \(path)"))
        }
        let verdicts = Dictionary(zip(connections.map(\.id), decisions(for: connections.map(\.request), without: watch.ruleID)), uniquingKeysWith: { first, _ in first })
        return NewAppReport(watch: watch, connections: connections, trackers: trackerCatalog, facts: program.facts, reasons: program.reasons) { c in
            self.known(c, verdict: verdicts[c.id], findings: findings)
        }
    }

    private func decisions(for requests: [ConnectionRequest], without own: UUID? = nil) -> [Verdict] {
        guard let evaluator, !requests.isEmpty else { return [] }
        var configuration = rulesAsWritten
        configuration.callMode = false
        configuration.dataLimited = []
        if let own {
            configuration.rules.removeAll { $0.id == own }
            configuration.order?.removeAll { $0 == own }
        }
        return evaluator.evaluate(requests, configuration: configuration, now: clock())
    }

    private func programFindings(_ watch: NewAppWatch) -> (facts: NewAppReport.ProgramFacts, reasons: [String]) {
        var facts: NewAppReport.ProgramFacts = [], reasons: [String] = []
        if let hash = newAppHashes[watch.id] {
            if let report = openHashReports[hash] {
                reasons.append(stored("OpenHash: \(Localization.inEnglish { report.title })"))
                if report.verdict == .hostile { facts.insert(.hostile) }
                if report.verdict == .suspicious { facts.insert(.suspicious) }
            }
            if let report = virusTotalReports[hash], report.found {
                reasons.append(stored("VirusTotal: \(report.malicious) engines call it malicious, \(report.suspicious) suspicious"))
                if report.malicious >= 3 { facts.insert(.hostile) } else if report.malicious + report.suspicious > 0 { facts.insert(.suspicious) }
            }
            if let report = atomScanReports[hash] {
                reasons.append(stored("atomscan: \(Localization.inEnglish { report.title })"))
                if report.verdict == .hostile { facts.insert(.hostile) }
                if report.verdict == .suspicious { facts.insert(.suspicious) }
            }
        }
        for finding in openSecurityAlerts where finding.severity > .info && finding.appNames.contains(watch.app.name) && finding.blockableHost == nil {
            facts.insert(.suspicious)
            reasons.append(Localization.inEnglish { "\(finding.kind.title): \(finding.message)" })
        }
        return (facts, reasons)
    }

    private func known(_ c: Connection, verdict: Verdict?, findings: [SecurityAlert]) -> NewAppReport.Known {
        var known = NewAppReport.Known()
        if let verdict {
            if let id = verdict.matchedBlocklistID {
                known.facts.insert(.listed)
                known.reasons.append(blocklists.first { $0.id == id }.map { stored("On the blocklist \($0.name)") } ?? stored("On the blocklist you use"))
            } else if let id = verdict.matchedRuleID, let rule = rule(id: id), !isForEverything(rule) {
                if rule.action == .deny, rule.condition.port == .any, rule.condition.transport == .any { known.facts.insert(.listed) }
                let title = Localization.inEnglish { ruleTitle(rule) }
                let reason = switch rule.action {
                case .allow: stored("Allow rule: \(title)")
                case .deny: stored("Deny rule: \(title)")
                case .ask: stored("Ask rule: \(title)")
                case .pass: stored("Continue rule: \(title)")
                }
                known.reasons.append(reason)
            }
        }
        for finding in findings where finding.entity == c.endpoint.displayHost || finding.entity == c.endpoint.ip {
            known.facts.insert(.finding)
            known.reasons.append(stored("Finding: \(Localization.inEnglish { finding.kind.title })"))
        }
        var answers = answered(c.endpoint.ip)
        if answers.isEmpty, let verdict = threatVerdicts[c.endpoint.ip] { answers = [verdict] }
        for answer in answers where answer.isBad {
            let status = SharedInfrastructure.suggestionStatus(of: answer)
            if let status { known.facts.insert(status == .malicious ? .malicious : .suspicious) }
            known.reasons.append(Self.reason(answer, isShared: status == nil))
        }
        for target in [c.endpoint.host, c.endpoint.ip].compactMap({ $0 }) {
            guard let report = virusTotalReports[target], report.malicious + report.suspicious > 0 else { continue }
            let isShared = SharedInfrastructure.isSharedAddress(target)
            if !isShared { known.facts.insert(report.malicious >= 3 ? .malicious : .suspicious) }
            known.reasons.append(isShared
                ? stored("VirusTotal: \(report.malicious + report.suspicious) engines flag \(target), but many sites share this address")
                : stored("VirusTotal: \(report.malicious + report.suspicious) engines flag \(target)"))
        }
        return known
    }

    private static func reason(_ answer: ThreatIntelVerdict, isShared: Bool) -> String {
        let provider = answer.provider.title
        return switch (answer.status == .malicious, isShared) {
        case (true, true): stored("\(provider): malicious, but many sites share this address")
        case (true, false): stored("\(provider): malicious")
        case (false, true): stored("\(provider): suspicious, but many sites share this address")
        case (false, false): stored("\(provider): suspicious")
        }
    }

    private func answered(_ ip: String) -> [ThreatIntelVerdict] { reputationAnswers(forIP: ip).filter { $0.status != .error } }

    public func uncheckedAddresses(of report: NewAppReport) -> [String] {
        guard features.reputation else { return [] }
        var seen = Set<String>(), found: [String] = []
        for endpoint in report.servers.flatMap(\.connections).map(\.endpoint) where !endpoint.isOnLocalNetwork {
            guard ThreatIntelFetcher.isShareable(endpoint.ip), seen.insert(endpoint.ip).inserted, answered(endpoint.ip).isEmpty else { continue }
            found.append(endpoint.ip)
            if found.count == NewAppReport.checksAtOnce { break }
        }
        return found
    }

    var newAppAnswerCount: Int {
        reputationAnswers.values.reduce(0) { $0 + $1.count } + virusTotalReports.count + openHashReports.count + atomScanReports.count + threatVerdicts.count
    }

    public static func aiReportID(_ watch: NewAppWatch) -> String { "newapp:\(watch.id)" }

    public func askAIAbout(report: NewAppReport) {
        askAI(id: Self.aiReportID(report.watch), facts: Self.facts(report), system: Self.newAppPrompt)
    }

    static func facts(_ report: NewAppReport) -> String {
        var lines = ["Application: \(oneLine(report.watch.app.name)) (\(report.watch.app.bundleID ?? "no bundle identifier"))"]
        lines += report.reasons
        lines.append("Servers, with what eNGF suggests:")
        lines += report.servers.prefix(60).map { server in
            "\(server.title): \(server.advice.action.title), \(server.connectionCount) connections, sent \(server.bytesSent), received \(server.bytesReceived) bytes"
                + (server.countryCodes.isEmpty ? "" : ", \(server.countryCodes.joined(separator: " "))")
                + (server.reasons.isEmpty ? "" : ". \(server.reasons.joined(separator: "; "))")
        }
        return lines.joined(separator: "\n").replacingOccurrences(of: NSHomeDirectory(), with: "~")
    }

    private static let newAppPrompt = """
        You are a security assistant inside eNGF, a personal firewall. A new application was watched for some days. From \
        its servers say in a short paragraph what the application most likely is and does on the network, which servers it \
        needs to work, which it does not, and whether anything looks unsafe. Plain language, no preamble, no lists. \
        Finish with one final line exactly: RECOMMENDATION: block|allow|monitor|log|none, for the application as a whole.
        """


    @discardableResult
    public func applyNewAppReport(_ report: NewAppReport, answers: [String: NewAppReport.Advice], rest: NewAppReport.Advice) -> Bool {
        let app = report.watch.app
        guard let group = ruleGroup(forNewRuleOf: app) else { fail(tr("No rule group"), tr("Create a rule group first.")); return false }
        let own = report.watch.ruleID
        let chosen = report.servers.map { (server: $0, answer: answers[$0.id] ?? $0.advice) }
            .filter { $0.answer != .ask || rest != .ask || (answers[$0.server.id] == .ask && isDecided($0.server, without: own)) }
            .sorted { ($0.answer, $1.server.title) > ($1.answer, $0.server.title) }
        let tightens = rest != .allow && chosen.allSatisfy { $0.answer == .block }
        guard permitsChange(by: .user, raisesProtection: tightens) else { return false }
        let left: [String]? = changeRulesTogether {
            guard dismissNewApp(report.watch.id) else { return nil }
            return enforce(makeRules(of: chosen, chosenIDs: Set(answers.keys), rest: rest, for: report, in: group))
        }
        guard let left else { return false }
        if !left.isEmpty {
            fail(tr("Some choices have no effect"), tr("Another rule or a blocklist still decides about \(left.formatted(.list(type: .and).locale(Localization.locale)))."))
        }
        return true
    }

    private func makeRules(of chosen: [(server: NewAppReport.Server, answer: NewAppReport.Advice)], chosenIDs: Set<String>,
                           rest: NewAppReport.Advice, for report: NewAppReport, in group: RuleGroup) -> [Made] {
        let app = report.watch.app
        var made: [Made] = []
        for (server, answer) in chosen {
            let condition = RuleCondition(app: .app(app.ref()), server: server.matcher, port: .any, transport: .any,
                                          direction: server.direction == .incoming ? .incoming : .outgoing)
            let same = rules.first { $0.isEnabled && $0.hasUnknownCondition != true && $0.condition == condition && $0.action == answer.action && $0.lifetime == .forever && isHere($0.machineID)
                && $0.groupID == group.id && isPlain($0) }
            guard let rule = same ?? addRule(Rule(notes: Self.reportNote, action: answer.action, condition: condition, createdAt: clock(), groupID: group.id)) else { continue }
            made.append(Made(title: server.title, rule: rule.id, answer: answer, isChosen: chosenIDs.contains(server.id), requests: server.connections.map(\.request)))
        }
        if rest != .ask, let rule = addNewAppRule(rest.action, for: app, notes: Self.reportNote) {
            made.append(Made(title: tr("every other server"), rule: rule.id, answer: rest, isChosen: rest != report.rest, isRest: true, requests: [Self.anyServer(for: app)]))
        }
        return made
    }

    private struct Made {
        let title: String, rule: UUID, answer: NewAppReport.Advice
        let isChosen: Bool
        var isRest = false
        let requests: [ConnectionRequest]
    }

    private func isDecided(_ server: NewAppReport.Server, without own: UUID?) -> Bool {
        decisions(for: server.connections.map(\.request), without: own).contains { verdict in
            verdict.action != .ask && (verdict.matchedBlocklistID != nil || verdict.matchedRuleID.flatMap { rule(id: $0) }.map { !isForEverything($0) } == true)
        }
    }

    private func enforce(_ made: [Made]) -> [String] {
        let own = Set(made.map(\.rule))
        for _ in 0..<8 {
            var isChanged = false
            for (one, deciders) in overruled(made) {
                for decider in deciders where resolve(one, against: decider, among: own) { isChanged = true }
            }
            if !isChanged { break }
        }
        return overruled(made).filter { one, deciders in
            (one.isChosen || one.answer == .block) && deciders.contains { !own.contains($0) || !isNarrower($0, than: one.rule) }
        }.map(\.0.title)
    }

    private func isNarrower(_ id: UUID, than other: UUID) -> Bool {
        guard let a = rule(id: id)?.condition.server, let b = rule(id: other)?.condition.server else { return false }
        return a != b && Self.isWithin(a, b)
    }

    private func overruled(_ made: [Made]) -> [(Made, Set<UUID>)] {
        let verdicts = decisions(for: made.flatMap(\.requests))
        guard verdicts.count == made.reduce(0, { $0 + $1.requests.count }) else { return [] }
        var start = 0
        return made.compactMap { one in
            let found = verdicts[start..<start + one.requests.count]
            start += one.requests.count
            let deciders = Set(found.filter { $0.action != one.answer.action }.compactMap { $0.matchedRuleID ?? $0.matchedBlocklistID }).subtracting([one.rule])
            return deciders.isEmpty ? nil : (one, deciders)
        }
    }

    private func resolve(_ one: Made, against decider: UUID, among own: Set<UUID>) -> Bool {
        guard var rule = rule(id: one.rule) else { return false }
        let other = self.rule(id: decider), overrules = one.isChosen || one.answer == .block
        if own.contains(decider) {
            guard isNarrower(rule.id, than: decider) else { return false }
            if isTopToBottom { return moveAbove(decider, rule.id) }
            guard other?.isPriority == true, !rule.isPriority, one.answer != .ask else { return false }
            rule.isPriority = true
            return updateRule(rule, by: .app)
        }
        if overrules, let other, isEarlierAnswer(other, to: one, for: rule) { return deleteRules([decider], by: .app) }
        if isTopToBottom {
            let isGeneral = other.map(isForEverything) ?? false
            return (isGeneral || (overrules && !one.isRest)) && moveAbove(decider, rule.id)
        }
        guard overrules, one.answer != .ask, !one.isRest, !rule.isPriority else { return false }
        rule.isPriority = true
        return updateRule(rule, by: .app)
    }

    private func moveAbove(_ decider: UUID, _ id: UUID) -> Bool {
        guard let order = evaluationOrder, let place = order.firstIndex(of: id), let above = order.firstIndex(of: decider), place > above else { return false }
        return moveInOrder([id], before: decider, separator: section(decider), by: .app) && evaluationOrder != order
    }

    private func isEarlierAnswer(_ earlier: Rule, to one: Made, for rule: Rule) -> Bool {
        guard let app = one.requests.first?.app, earlier.appRef?.matches(app) == true, isPlain(earlier),
              Self.isWithin(earlier.condition.server, rule.condition.server),
              rule.condition.direction == .both || rule.condition.direction == earlier.condition.direction else { return false }
        var plain = rule.condition
        (plain.app, plain.server, plain.port) = (earlier.condition.app, earlier.condition.server, earlier.condition.port)
        (plain.transport, plain.direction) = (earlier.condition.transport, earlier.condition.direction)
        return plain == earlier.condition
    }

    private func isPlain(_ rule: Rule) -> Bool {
        guard let used = enforcedRules.first(where: { $0.id == rule.id }), used.isEnabled else { return false }
        return used == Rule(id: used.id, name: used.name, notes: used.notes, action: used.action, condition: used.condition, createdAt: used.createdAt,
                            modifiedAt: used.modifiedAt, lastMatchedAt: used.lastMatchedAt, matchCount: used.matchCount, lifetime: used.lifetime,
                            groupID: used.groupID, sortOrder: used.sortOrder, isPriority: used.isPriority, isUnapproved: used.isUnapproved, machineID: used.machineID)
    }

    private static func isWithin(_ server: ServerMatcher, _ wider: ServerMatcher) -> Bool {
        switch (server, wider) {
        case (_, .any): true
        case (.host(let name), .domain(let domain)), (.domain(let name), .domain(let domain)): name == domain || name.hasSuffix("." + domain)
        default: server == wider
        }
    }

    public func exportNewAppReport(_ report: NewAppReport) -> AppRecordingReport {
        let watch = report.watch, now = clock()
        let recording = AppRecording(app: watch.app, started: watch.started, duration: max(1, now.timeIntervalSince(watch.started)), connections: [])
        var result = recording.report(connections: report.servers.flatMap(\.connections), ended: now)
        result.advice = Localization.inEnglish {
            report.servers.map { "\($0.title): \($0.advice.action.title)" + ($0.reasons.isEmpty ? "" : " (\($0.reasons.joined(separator: "; ")))") }
        }
        return result
    }
}

extension NewAppReport {
    static let checksAtOnce = 25
}
