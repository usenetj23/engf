import AppKit
import ENGFCore

extension AppModel {
    public func sessionWillEnd() async {
        let ending = rulesEnding(.logout)
        guard !ending.isEmpty, !storeUnreadable else { return }
        dropRules(ending, apply: false)
        await deliver(engineConfiguration)
    }

    func purgeSessionRules() async {
        let now = clock()
        let boot = Int(systemBoot().timeIntervalSince1970)
        let previousBoot = await savedNumber(StoreKey.bootTime)
        let rebooted = previousBoot.map { $0 < boot - 120 } ?? false
        persist(.setting(StoreKey.bootTime, String(boot)))
        let session = loginSession()
        let previousSession = await savedNumber(StoreKey.loginSession)
        let loggedOut = rebooted || (session != nil && previousSession != nil && session != previousSession)
        if let session { persist(.setting(StoreKey.loginSession, String(session))) }
        endRules(rulesEnding(.launch(afterRestart: rebooted, afterLogout: loggedOut), at: now), apply: false)
    }

    private func savedNumber(_ key: String) async -> Int? {
        guard let saved = try? await store.setting(key) else { return nil }
        return Int(saved)
    }

    func endExpiredRules(at now: Date) {
        endRules(rulesEnding(.time, at: now), apply: true)
    }

    func rulesEnding(_ end: LiveSetup.End, at now: Date? = nil) -> Set<UUID> {
        let now = now ?? clock()
        if !isSetupLost {
            do { return Set(try liveSetup.endedRules(end, now: now)) } catch {
                log.error("which rules end could not be read: \(String(describing: error), privacy: .public)")
            }
        }
        return Set(rules.filter { Self.isEnding($0, end, at: now) }.map(\.id))
    }

    private static func isEnding(_ rule: Rule, _ end: LiveSetup.End, at now: Date) -> Bool {
        switch (end, rule.lifetime) {
        case (.time, .until), (.launch, .until): return rule.lifetime.isExpired(at: now)
        case (.launch, .untilQuit), (.logout, .untilLogout): return true
        case (.launch(let restarted, _), .untilRestart): return restarted
        case (.launch(_, let loggedOut), .untilLogout): return loggedOut
        case (.quit(let app, let pattern), .untilQuit):
            guard case .app(let ref) = rule.condition.app else { return false }
            return ref.bundleID == app || ref.path.map { $0 == app || $0 == pattern } == true
        default: return false
        }
    }

    private func endRules(_ over: Set<UUID>, apply: Bool) {
        guard !over.isEmpty else { return }
        keepEnded(rules.filter { over.contains($0.id) })
        dropRules(over, apply: apply)
    }


    func untilQuitApps() -> [AppRef] { rules.compactMap(\.untilQuitApp) }

    func hasUntilQuitRule(for app: AppIdentity) -> Bool {
        rules.contains { $0.untilQuitApp?.matches(app) == true }
    }

    func watchUntilQuitApps() {
        guard exitWatcher != nil else { return }
        let apps = untilQuitApps()
        guard !apps.isEmpty else { return }
        let since = Date().addingTimeInterval(-600)
        for flow in flows.values where flow.isLive || flow.lastSeen >= since {
            guard let pid = flow.pid, apps.contains(where: { $0.matches(flow.app) }) else { continue }
            watchProcess(pid, of: flow.app)
        }
    }

    func watchProcess(_ pid: Int32, of app: AppIdentity) {
        guard let watcher = exitWatcher, !app.path.isEmpty,
              AppIdentityResolver.executablePath(pid: pid) == app.path else { return }
        watcher.watch(pid: pid, key: app.id)
    }


    func pinTeamlessAppRefs() async {
        let inRules = rules.compactMap { rule -> AppRef? in if case .app(let ref) = rule.condition.app { ref } else { nil } }
        var lookups: [String: String?] = [:]
        for ref in inRules + appGroups.flatMap(\.members) {
            guard let bundleID = ref.teamlessBundleID, lookups.index(forKey: bundleID) == nil else { continue }
            lookups[bundleID] = ref.path
        }
        guard !lookups.isEmpty else { return }
        let request = lookups
        let teams = await Task.detached(priority: .utility) { Self.developerTeams(request) }.value
        guard !teams.isEmpty else { return }
        let pinned: (AppRef) -> AppRef = { ref in
            guard let bundleID = ref.teamlessBundleID, let team = teams[bundleID] else { return ref }
            var withTeam = ref
            withTeam.teamID = team
            return withTeam
        }
        var next = rules, changed: [Rule] = []
        for i in next.indices {
            guard case .app(let ref) = next[i].condition.app, let bundleID = ref.teamlessBundleID, teams[bundleID] != nil else { continue }
            next[i].condition.app = .app(pinned(ref))
            changed.append(next[i])
        }
        if !changed.isEmpty {
            rules = next
            persist(.rules(changed))
        }
        let groups = appGroups.map { group in
            var group = group
            group.members = group.members.map(pinned)
            return group
        }
        if groups != appGroups { changeSetup([.replace(groups)], by: .app) }
    }

    nonisolated private static func developerTeams(_ lookups: [String: String?]) -> [String: String] {
        let resolver = AppIdentityResolver()
        var teams: [String: String] = [:]
        for (bundleID, saved) in lookups {
            let installed = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID).flatMap { Bundle(url: $0)?.executableURL?.path }
            for path in [saved, installed].compactMap({ $0 }) {
                let app = resolver.identity(executablePath: path)
                let named = app.bundleID == bundleID || app.helperBundleID == bundleID
                guard named, app.signing.kind == .developerID, let team = app.signing.teamID else { continue }
                teams[bundleID] = team
                break
            }
        }
        return teams
    }
}

extension Rule {
    var untilQuitApp: AppRef? {
        guard lifetime == .untilQuit, case .app(let ref) = condition.app else { return nil }
        return ref
    }
}

private extension AppRef {
    var teamlessBundleID: String? { identifyBy == .signature && teamID == nil ? bundleID : nil }
}
