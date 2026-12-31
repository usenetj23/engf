import Foundation
import ENGFCore

extension AppModel {
    @discardableResult
    public func addPortGroup(name: String, entries: [String] = []) -> PortGroup {
        let group = PortGroup(name: name, entries: entries)
        changeSetup([.add(group, LiveSetup.Uses(rules: 0))], by: .user)
        return portGroups.first { $0.id == group.id } ?? group
    }

    public func updatePortGroup(_ group: PortGroup, by origin: ChangeOrigin = .user) {
        changeSetup([.change(group)], by: origin)
    }

    @discardableResult
    public func deletePortGroup(_ id: UUID, deletingRules: Bool, by origin: ChangeOrigin = .user) -> Bool {
        let targeting = Set(rules(targetingPortGroup: id).map(\.id))
        return changeSetup([.delete(.portGroups, id, LiveSetup.Uses(rules: targeting.count), takesRules: deletingRules)], by: origin) {
            guard !targeting.isEmpty else { return }
            if origin != .app { newAppRulesDeleted(targeting) }
            dropRules(targeting, forSync: true, apply: false)
        }
    }

    public func rules(targetingPortGroup id: UUID) -> [Rule] { rules.filter { $0.condition.port == .group(id) } }

    func portText(_ condition: RuleCondition) -> String {
        let base: String
        if case .group(let id) = condition.port {
            base = portGroups.first { $0.id == id }.map { tr("\($0.name) (port group)") } ?? tr("Missing port group")
        } else {
            base = condition.port.title
        }
        return condition.transport == .any ? base : "\(base) \(condition.transport.title)"
    }
}
