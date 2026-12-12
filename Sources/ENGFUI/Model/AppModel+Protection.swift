import Foundation
import ENGFCore

extension AppModel {

    public func pauseProtection(for duration: TimeInterval?, by origin: ChangeOrigin = .app) {
        guard permitsChange(by: origin) else { return }
        let p = FilterPause(until: duration.map { clock().addingTimeInterval($0) })
        pause = p
        if let data = try? JSONEncoder().encode(p) { persist(.setting(StoreKey.pause, String(decoding: data, as: UTF8.self))) }
        schedulePauseExpiry()
        pushConfiguration()
    }

    public func resumeProtection() {
        pauseExpiry?.cancel()
        pauseExpiry = nil
        guard pause != nil else { return }
        pause = nil
        persist(.setting(StoreKey.pause, ""))
        pushConfiguration()
    }

    func schedulePauseExpiry() {
        pauseExpiry?.cancel()
        guard let until = pause?.until else { pauseExpiry = nil; return }
        pauseExpiry = Task { [weak self] in
            let wait = until.timeIntervalSinceNow
            if wait > 0 { try? await Task.sleep(for: .seconds(wait)) }
            guard !Task.isCancelled, let self, self.pause?.until == until else { return }
            self.resumeProtection()
        }
    }


    public func setLockdown(_ on: Bool, by origin: ChangeOrigin = .app) {
        guard lockdown != on else { return }
        guard permitsChange(by: origin, raisesProtection: on) else { return }
        lockdown = on
        persist(.setting(StoreKey.lockdown, on ? "1" : ""))
        auditLog?.append(on ? "lockdown on" : "lockdown off", "")
        pushConfiguration()
    }

    public var isLockdownEnforced: Bool { lockdown && filterEnabled && status.isFiltering }

    func serverForRule(_ c: Connection) -> ServerMatcher? {
        if let server = c.endpoint.ruleServer { return server }
        guard c.endpoint.isAddressUnknown else { return .any }
        fail("Unknown server", "This connection has no server name or address. Use New Rule to choose what to match.")
        return nil
    }

    public func recentlyBlocked(within window: TimeInterval = 3600) -> [Connection] {
        let since = clock().addingTimeInterval(-window)
        return connections.filter { $0.isDenied && $0.lastSeen >= since }
    }

    @discardableResult
    public func allowBlocked(_ c: Connection) -> Rule? { allowBlockedConnection(c)?.rule }

    private func allowBlockedConnection(_ c: Connection) -> (rule: Rule, isNew: Bool)? {
        guard let server = serverForRule(c) else { return nil }
        let condition = RuleCondition(app: .app(c.app.ref()), server: server, port: .any, transport: .any,
                                      direction: c.direction == .incoming ? .incoming : .outgoing)
        var rule: Rule
        var isNew = false
        if var existing = rules.first(where: { $0.action == .allow && $0.condition == condition && $0.lifetime == .forever }) {
            if !existing.isEnabled { existing.isEnabled = true; updateRule(existing) }
            rule = existing
        } else {
            guard let g = ruleGroup(forNewRuleOf: c.app) else { fail("No rule group", "Create a rule group first."); return nil }
            guard let added = addRule(Rule(action: .allow, condition: condition, createdAt: clock(), groupID: g.id)) else { return nil }
            rule = added
            isNew = true
        }
        let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
        if isTopToBottom {
            ensureDecides(rule, for: request)
        } else if !rule.isPriority, evaluateIgnoringPause(request)?.action != .allow {
            rule.isPriority = true
            updateRule(rule)
        }
        if let verdict = evaluateIgnoringPause(request), verdict.action == .allow, var flow = flows[c.id], flow.verdict != verdict {
            flow.verdict = verdict
            flows[c.id] = flow
            flowChanged(c.id, listedAt: flow.lastSeen)
            refreshConnections()
        }
        return (rule, isNew)
    }

    func evaluateIgnoringPause(_ request: ConnectionRequest) -> Verdict? {
        var configuration = engineConfiguration
        configuration.pause = nil
        return evaluator?.evaluate(request, configuration: configuration, now: clock())
    }

    @discardableResult
    public func allowAllBlocked(_ list: [Connection]) -> [UUID] {
        var made: [UUID] = []
        for c in list where flows[c.id]?.isDenied ?? c.isDenied {
            if let result = allowBlockedConnection(c), result.isNew { made.append(result.rule.id) }
        }
        return made
    }

    public func removeRules(_ ids: [UUID]) {
        for id in ids { _ = deleteRule(id) }
    }


    public func setRulePriority(_ id: UUID, _ isPriority: Bool) {
        guard var r = rule(id: id), r.isPriority != isPriority else { return }
        r.isPriority = isPriority
        updateRule(r)
    }


    public func changedProgramRules(for app: AppIdentity) -> [Rule] {
        rules.filter { if case .app(let ref) = $0.condition.app { ref.isChangedProgram(app) } else { false } }
    }

    @discardableResult
    func repinChangedProgramRules(for app: AppIdentity) -> [Rule] {
        guard let hash = app.signing.cdhash else { return [] }
        var changed: [Rule] = []
        for var r in changedProgramRules(for: app) {
            guard case .app(var ref) = r.condition.app else { continue }
            ref.pinnedHash = hash
            r.condition.app = .app(ref)
            updateRule(r)
            changed.append(r)
        }
        return changed
    }

    static let denyChangedNote = "Added with Deny This Program after it changed. Delete this rule to undo."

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

    public func repinRuleToProgramOnDisk(_ id: UUID) {
        guard var r = rule(id: id), case .app(var ref) = r.condition.app, ref.identifyBy == .path, let path = ref.path,
              let hash = AppIdentityResolver.codeHash(executablePath: path) else { return }
        ref.pinnedHash = hash
        r.condition.app = .app(ref)
        updateRule(r)
    }
}

extension AppRef {
    var unpinned: AppRef { var r = self; r.pinnedHash = nil; return r }
}
