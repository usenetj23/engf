import AppKit
import ENGFCore

extension AppModel {
    func isServiceBlocked(_ service: InternetService) -> Bool {
        guard group(id: ServiceCatalog.groupID)?.isEnabled == true else { return false }
        let needed = ServiceCatalog.rules(for: service, apps: [], createdAt: .distantPast).map(\.id)
        let enabled = Set(rules.filter { $0.groupID == ServiceCatalog.groupID && $0.isEnabled && $0.action == .deny }.map(\.id))
        return needed.allSatisfy(enabled.contains)
    }

    func setService(_ service: InternetService, blocked: Bool) {
        let ids = ServiceCatalog.ruleIDs(for: service)
        guard blocked else {
            deleteRules(rules.map(\.id).filter(ids.contains))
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
        rules.count { rule in
            guard rule.action == .allow, rule.isEnabled, group(id: rule.groupID)?.isEnabled == true else { return false }
            var servers = [rule.condition.server]
            if case .group(let id) = rule.condition.server { servers = hostGroups.first { $0.id == id }?.matchers ?? [] }
            return servers.contains { server in
                let name: String
                switch server {
                case .host(let host): name = host
                case .domain(let domain): name = domain
                case .any, .cidr, .group, .network, .regex, .unsupported: return false
                }
                return service.hosts.contains(name) || service.domains.contains { name == $0 || name.hasSuffix(".\($0)") }
            }
        }
    }

    private func ensureServiceGroup() {
        if group(id: ServiceCatalog.groupID) == nil {
            let g = ServiceCatalog.group(sortOrder: (groups.map(\.sortOrder).max() ?? -1) + 1)
            groups.append(g)
            persist(.groups([g]))
        } else if group(id: ServiceCatalog.groupID)?.isEnabled == false {
            setGroupEnabled(ServiceCatalog.groupID, true)
        }
        for profile in profiles where !profile.enabledGroupIDs.contains(ServiceCatalog.groupID) {
            var changed = profile
            changed.enabledGroupIDs.insert(ServiceCatalog.groupID)
            updateProfile(changed)
        }
    }

    nonisolated static func defaultInstalledApp(bundleID: String) -> AppRef? {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID),
              let executable = Bundle(url: url)?.executableURL else { return nil }
        return AppIdentityResolver().identity(executablePath: executable.path).ref()
    }
}
