import AppKit
import ENGFCore

extension AppModel {
    func isServiceBlocked(_ service: InternetService) -> Bool {
        guard group(id: ServiceCatalog.groupID)?.isEnabled == true else { return false }
        let needed = ServiceCatalog.rules(for: service, apps: [], createdAt: .distantPast).map(\.id)
        let enabled = Set(rules.filter { $0.groupID == ServiceCatalog.groupID && $0.isEnabled && $0.action == .deny }.map(\.id))
        return needed.allSatisfy(enabled.contains)
    }

    func setService(_ service: InternetService, blocked: Bool, by origin: ChangeOrigin = .user) {
        let ids = ServiceCatalog.ruleIDs(for: service)
        guard blocked else {
            deleteRules(rules.map(\.id).filter(ids.contains), by: origin)
            return
        }
        ensureServiceGroup()
        let apps = service.bundleIDs.compactMap { installedServiceApp($0) }
        for rule in ServiceCatalog.rules(for: service, apps: apps, createdAt: clock()) {
            if let existing = self.rule(id: rule.id) {
                if !existing.isEnabled { setRuleEnabled(rule.id, true) }
            } else {
                let added = addRule(rule)
                if rule.action == .deny { placeOnTop(added) }
            }
        }
    }

    func serviceExceptions(_ service: InternetService) -> Int {
        let places = evaluationOrder.map { Dictionary(zip($0, 0...), uniquingKeysWith: min) }
        let blocks = ServiceCatalog.rules(for: service, apps: [], createdAt: .distantPast)
        return rules.count { rule in
            guard rule.action == .allow, rule.isEnabled, group(id: rule.groupID)?.isEnabled == true,
                  service.developer.map({ canBe(rule.condition.app, of: $0) }) ?? true else { return false }
            var servers = [rule.condition.server]
            if case .group(let id) = rule.condition.server { servers = hostGroups.first { $0.id == id }?.matchers ?? [] }
            return servers.contains { server in
                guard let name = server.namedHost else { return false }
                let covering = blocks.filter { $0.condition.server.covers(name) }
                guard let places, !covering.isEmpty else { return !covering.isEmpty }
                return (places[rule.id] ?? .max) < covering.compactMap { places[$0.id] }.min() ?? .max
            }
        }
    }

    private func canBe(_ app: AppMatcher, of developer: DeveloperRef) -> Bool {
        func holds(_ members: [AppRef]?) -> Bool { members?.contains { $0.teamID == developer.teamID } ?? false }
        return switch app {
        case .any: true
        case .app(let ref): holds([ref])
        case .developer(let other): other.teamID == developer.teamID
        case .group(let id): holds(appGroups.first { $0.id == id }?.members)
        case .tag(let tag): appGroups.contains { $0.tags.contains(tag) && holds($0.members) }
        default: false
        }
    }

    private func ensureServiceGroup() { ensureGroupInEveryProfile(ServiceCatalog.group(sortOrder: 0)) }

    func ensureGroupInEveryProfile(_ wanted: RuleGroup) {
        if group(id: wanted.id) == nil {
            var g = wanted
            g.sortOrder = (groups.map(\.sortOrder).max() ?? -1) + 1
            groups.append(g)
            persist(.groups([g]))
        } else if group(id: wanted.id)?.isEnabled == false {
            setGroupEnabled(wanted.id, true)
        }
        for profile in profiles where !profile.enabledGroupIDs.contains(wanted.id) {
            var changed = profile
            changed.enabledGroupIDs.insert(wanted.id)
            updateProfile(changed)
        }
    }

    nonisolated static func defaultInstalledApp(bundleID: String) -> AppRef? {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID),
              let executable = Bundle(url: url)?.executableURL else { return nil }
        return AppIdentityResolver().identity(executablePath: executable.path).ref()
    }
}

private extension ServerMatcher {
    var namedHost: String? {
        switch self {
        case .host(let name), .domain(let name): name
        case .any, .cidr, .group, .network, .regex, .unsupported: nil
        }
    }

    func covers(_ name: String) -> Bool {
        switch self {
        case .host(let host): host == name
        case .domain(let domain): name == domain || name.hasSuffix(".\(domain)")
        case .any, .cidr, .group, .network, .regex, .unsupported: false
        }
    }
}
