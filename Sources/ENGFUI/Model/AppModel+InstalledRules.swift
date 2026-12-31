import Foundation
import ENGFCore

extension AppModel {
    func addRulesForInstalledApps(_ installed: [AppIdentity], now: Date = Date()) {
        guard let group = defaultGroup else { return }
        var covered = Set(rules.compactMap { rule -> String? in
            if case .app(let ref) = rule.condition.app { ref.bundleID } else { nil }
        })
        var made: [Rule] = []
        for app in installed where app.signing.kind == .developerID {
            guard let bundleID = app.bundleID, app.signing.teamID != nil, covered.insert(bundleID).inserted else { continue }
            let condition = RuleCondition(app: .app(app.ref()), server: .any, port: .any, transport: .any, direction: .outgoing)
            let rule = Rule(action: .allow, condition: condition, createdAt: now, groupID: group.id, isUnapproved: true)
            guard validate(rule).isEmpty else { continue }
            made.append(rule)
        }
        guard !made.isEmpty else { return }
        do { made = try bringRules(made) } catch { return fail(tr("Can’t create the rule"), error.localizedDescription) }
        clearSyncDeletions(for: made.map(\.id))
        saveRules(made)
    }

    func allowInstalledApps() {
        Task {
            let found = await Task.detached(priority: .utility) {
                AppCatalog.installed().compactMap { $0.path.map { AppCatalog.resolver.identity(executablePath: $0) } }
            }.value
            addRulesForInstalledApps(found)
        }
    }
}
