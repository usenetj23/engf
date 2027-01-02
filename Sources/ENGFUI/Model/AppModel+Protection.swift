import Foundation
import ENGFCore

extension AppModel {

    public func pauseProtection(for duration: TimeInterval?, by origin: ChangeOrigin = .app) {
        guard permits(.pause, by: origin) else { return }
        setPause(FilterPause(until: duration.map { clock().addingTimeInterval($0) }))
    }

    public func resumeProtection() {
        pauseExpiry?.cancel()
        pauseExpiry = nil
        guard let pause else { return }
        if pause.until.map({ $0 > clock() }) ?? true { endHoldingBackAsStricter() } else if filterEnabled, !monitorOnly { wasLooseAtLoad = false }
        setPause(nil)
    }

    private func setPause(_ next: FilterPause?) {
        pause = next
        if let next {
            if let data = try? JSONEncoder().encode(next) { persist(.setting(StoreKey.pause, String(decoding: data, as: UTF8.self))) }
        } else {
            persist(.setting(StoreKey.pause, ""))
        }
        if next != nil { schedulePauseExpiry() }
        pushConfiguration()
    }

    func schedulePauseExpiry() {
        pauseExpiry?.cancel()
        pauseExpiry = nil
        guard let end = pause?.until else { return }
        pauseExpiry = Task { [weak self] in
            let left = end.timeIntervalSinceNow
            if left > 0 { try? await Task.sleep(for: .seconds(left)) }
            guard !Task.isCancelled, self?.pause?.until == end else { return }
            self?.resumeProtection()
        }
    }


    public func setLockdown(_ on: Bool, by origin: ChangeOrigin = .app) {
        guard lockdown != on else { return }
        guard permits(.lockdown(on), by: origin) else { return }
        if on, storeUnreadable { return fail(tr("Lockdown is not on"), unreadableStoreText) }
        if on { endHoldingBack() }
        lockdown = on
        persist(.setting(StoreKey.lockdown, on ? "1" : ""))
        auditLog?.append(on ? "lockdown on" : "lockdown off", "")
        pushConfiguration()
    }

    public var isLockdownEnforced: Bool { lockdown && filterEnabled && status.isFiltering }

    func serverForRule(_ c: Connection) -> ServerMatcher? {
        if let server = c.endpoint.ruleServer { return server }
        guard c.endpoint.isAddressUnknown else { return .any }
        fail(tr("Unknown server"), tr("This connection has no server name or address. Use New Rule to choose what to match."))
        return nil
    }


    public func recentlyBlocked(within window: TimeInterval = 3600) -> [Connection] {
        connectionsRefused(since: clock().addingTimeInterval(-window))
    }

    static func narrowing(_ blocked: [Connection], browsersOnly: Bool, matching word: String) -> [Connection] {
        let word = word.trimmingCharacters(in: .whitespaces)
        return blocked.filter { c in
            (!browsersOnly || KnownBrowsers.isBrowser(c.app))
                && (word.isEmpty || c.endpoint.displayHost.localizedCaseInsensitiveContains(word) || c.app.name.localizedCaseInsensitiveContains(word))
        }
    }

    @discardableResult
    public func allowBlocked(_ c: Connection) -> Rule? {
        if case .allowed(let rule, _) = allowBlockedConnection(c) { return rule }
        return nil
    }

    @discardableResult
    public func allowAllBlocked(_ list: [Connection]) -> [UUID] {
        var made: [UUID] = []
        for c in list where flows[c.id]?.isDenied ?? c.isDenied {
            switch allowBlockedConnection(c) {
            case .allowed(let rule, isNew: true): made.append(rule.id)
            case .allowed, .skipped: continue
            case .refused: return made
            }
        }
        return made
    }

    enum AllowOutcome { case allowed(Rule, isNew: Bool), skipped, refused }

    private func allowBlockedConnection(_ c: Connection) -> AllowOutcome {
        guard let server = serverForRule(c) else { return .skipped }
        let condition = RuleCondition(app: .app(c.app.ref()), server: server, port: .any, transport: .any,
                                      direction: c.direction == .incoming ? .incoming : .outgoing)
        guard let (allowing, isNew) = allowRule(for: condition, app: c.app) else { return .skipped }
        let request = c.request
        var rule = allowing
        let origin: ChangeOrigin = isNew ? .app : .user
        if isTopToBottom {
            guard ensureDecides(rule, for: request, by: origin) else { return .refused }
        } else if !rule.isPriority, evaluateIgnoringPause(request)?.action != .allow {
            rule.isPriority = true
            guard updateRule(rule, by: origin) else { return .refused }
        }
        recordAllowed(c.id, request)
        return .allowed(rule, isNew: isNew)
    }

    private func allowRule(for condition: RuleCondition, app: AppIdentity) -> (Rule, isNew: Bool)? {
        if var lasting = rules.first(where: { $0.hasUnknownCondition != true && $0.condition == condition && $0.action == .allow && $0.lifetime == .forever }) {
            if !lasting.isEnabled {
                lasting.isEnabled = true
                updateRule(lasting)
            }
            return (lasting, false)
        }
        guard let group = ruleGroup(forNewRuleOf: app) else { fail(tr("No rule group"), tr("Create a rule group first.")); return nil }
        return addRule(Rule(action: .allow, condition: condition, createdAt: clock(), groupID: group.id)).map { ($0, true) }
    }

    private func recordAllowed(_ id: String, _ request: ConnectionRequest) {
        guard let now = evaluateIgnoringPause(request), now.action == .allow,
              let recorded = flows[id]?.verdict, recorded != now else { return }
        flows[id]?.verdict = now
        flowChanged(id)
        refreshConnections()
    }

    func evaluateIgnoringPause(_ request: ConnectionRequest) -> Verdict? {
        var unpaused = engineConfiguration
        unpaused.pause = nil
        return evaluator?.evaluate(request, configuration: unpaused, now: clock())
    }


    public func changedProgramRules(for app: AppIdentity) -> [Rule] {
        rules.filter { $0.appRef?.isChangedProgram(app) == true }
    }

    @discardableResult
    func repinChangedProgramRules(for app: AppIdentity) -> [Rule] {
        guard let hash = app.signing.cdhash else { return [] }
        let moved = changedProgramRules(for: app).compactMap { $0.pinned(to: hash) }
        if !moved.isEmpty { updateRules(moved, by: .app) }
        return moved
    }

    static let maxCheckedPrograms = 4_096

    func checkProgramChange(_ app: AppIdentity) {
        guard let hash = app.signing.cdhash, !app.path.isEmpty else { return }
        let key = Self.programKey(app.path, hash)
        if checkedPrograms.count >= Self.maxCheckedPrograms { checkedPrograms.removeAll() }
        guard checkedPrograms.insert(key).inserted else { return }
        let stale = changedProgramRules(for: app)
        guard !stale.isEmpty else { return }
        if Self.isSameProgram(app, as: stale), programCodeHashes(app.path).contains(hash) {
            repinChangedProgramRules(for: app)
            noticeProgramUpdated(app, rules: stale.count)
        } else if changedPrograms.insert(key).inserted {
            noticeProgramChanged(app, rules: stale.count)
        }
    }

    static func programKey(_ path: String, _ hash: String) -> String { path + "|" + hash }

    static func isSameProgram(_ app: AppIdentity, as rules: [Rule]) -> Bool {
        guard app.signing.kind == .developerID, app.signing.isVerified, let team = app.signing.teamID else { return false }
        return rules.allSatisfy { r in
            guard case .app(let ref) = r.condition.app, ref.teamID == team else { return false }
            if let id = ref.bundleID, id == app.bundleID { return true }
            if let id = ref.signingIdentifier, id == app.signing.identifier { return true }
            return false
        }
    }

    func isChangedProgram(_ app: AppIdentity) -> Bool {
        guard let hash = app.signing.cdhash, !changedPrograms.isEmpty else { return false }
        let key = Self.programKey(app.path, hash)
        guard changedPrograms.contains(key) else { return false }
        if changedProgramRules(for: app).isEmpty { changedPrograms.remove(key); return false }
        return true
    }

    static let changedProgramReason = "its rules were made for an earlier version of this program"

    static let denyChangedNote = stored("Added with Deny This Program after it changed. Delete this rule to undo.")

    public func denyChangedProgram(_ alert: PendingAlert) async {
        guard let path = alert.app.path.isEmpty || changedProgramRules(for: alert.app).isEmpty ? nil : alert.app.path,
              let group = group(forAnswer: AlertDecision(action: .deny, serverScope: .any, remember: .forever), to: alert.app)
        else { return }
        let rule = Rule(notes: Self.denyChangedNote, action: .deny,
                        condition: RuleCondition(app: .app(AppRef(name: alert.app.name, path: path, identifyBy: .path)),
                                                 direction: .both),
                        groupID: group.id, isPriority: true)
        guard addRule(rule) != nil else { return }
        for waiting in pendingAlerts where waiting.app.path == path {
            await resolveAlert(waiting, decision: AlertDecision(action: .deny, serverScope: .host, remember: .once))
        }
    }

    public func repinRuleToProgramOnDisk(_ id: UUID) { repinRulesToProgramOnDisk([id]) }

    public func repinRulesToProgramOnDisk(_ ids: [UUID]) {
        var hashes: [String: String?] = [:]
        let changed = ids.compactMap { id -> Rule? in
            guard let r = rule(id: id), let ref = r.appRef, ref.identifyBy == .path, let path = ref.path else { return nil }
            if hashes[path] == nil { hashes[path] = .some(AppIdentityResolver.codeHash(executablePath: path)) }
            guard let hash = hashes[path] ?? nil else { return nil }
            return r.pinned(to: hash)
        }
        guard !changed.isEmpty else { return }
        updateRules(changed)
        let paths = Set(changed.compactMap { r -> String? in if case .app(let ref) = r.condition.app { ref.path } else { nil } })
        changedPrograms = changedPrograms.filter { key in !paths.contains { key.hasPrefix($0 + "|") } }
    }
}

extension Rule {
    var appRef: AppRef? {
        if case .app(let ref) = condition.app { ref } else { nil }
    }

    func pinned(to hash: String) -> Rule? {
        guard var ref = appRef else { return nil }
        ref.pinnedHash = hash
        var moved = self
        moved.condition.app = .app(ref)
        return moved
    }
}
