import AppKit
import ENGFCore

extension AppModel {
    public func sessionWillEnd() async {
        let ending = Set(rules.filter { $0.lifetime == .untilLogout }.map(\.id))
        guard !ending.isEmpty, !storeUnreadable else { return }
        dropRules(ending, apply: false)
        await backend?.apply(configuration: engineConfiguration)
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
        endRules(rules.filter { $0.lifetime.isOver(atLaunch: now, afterRestart: rebooted, afterLogout: loggedOut) }, apply: false)
    }

    private func savedNumber(_ key: String) async -> Int? {
        guard let saved = try? await store.setting(key) else { return nil }
        return Int(saved)
    }

    func endExpiredRules(at now: Date) {
        endRules(rules.filter { $0.lifetime.isExpired(at: now) }, apply: true)
    }

    private func endRules(_ over: [Rule], apply: Bool) {
        guard !over.isEmpty else { return }
        keepEnded(over)
        dropRules(Set(over.map(\.id)), apply: apply)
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
        var changed: [Rule] = []
        for i in rules.indices {
            guard case .app(let ref) = rules[i].condition.app, let bundleID = ref.teamlessBundleID, teams[bundleID] != nil else { continue }
            rules[i].condition.app = .app(pinned(ref))
            changed.append(rules[i])
        }
        if !changed.isEmpty { persist(.rules(changed)) }
        for i in appGroups.indices {
            let members = appGroups[i].members.map(pinned)
            guard members != appGroups[i].members else { continue }
            appGroups[i].members = members
            persist(.appGroups([appGroups[i]]))
        }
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

private extension Rule {
    var untilQuitApp: AppRef? {
        guard lifetime == .untilQuit, case .app(let ref) = condition.app else { return nil }
        return ref
    }
}

private extension AppRef {
    var teamlessBundleID: String? { identifyBy == .signature && teamID == nil ? bundleID : nil }
}
