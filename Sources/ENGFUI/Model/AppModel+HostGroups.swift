import Foundation
import ENGFCore

extension AppModel {
    @discardableResult
    public func addHostGroup(name: String, entries: [String] = [], kind: HostGroup.Kind = .group, ports: [String] = []) -> HostGroup {
        let group = HostGroup(name: name, entries: entries, kind: kind, ports: ports)
        changeSetup([.add(group, LiveSetup.Uses(rules: 0))], by: .user)
        return hostGroups.first { $0.id == group.id } ?? group
    }

    public func updateHostGroup(_ group: HostGroup, by origin: ChangeOrigin = .user) {
        changeSetup([.change(group)], by: origin)
    }

    @discardableResult
    public func deleteHostGroup(_ id: UUID, deletingRules: Bool, by origin: ChangeOrigin = .user) -> Bool {
        guard !isSetupLost, hostGroups.contains(where: { $0.id == id }) else { return false }
        let targeting = rules(targetingHostGroup: id)
        if !targeting.isEmpty {
            guard deletingRules, deleteRules(targeting.map(\.id), by: origin) else { return false }
        }
        guard hostGroups.contains(where: { $0.id == id }) else { return true }
        return changeSetup([.delete(.hostGroups, id, LiveSetup.Uses(rules: rules(targetingHostGroup: id).count))], by: origin)
    }

    public func rules(targetingHostGroup id: UUID) -> [Rule] { rules.filter { $0.condition.server == .group(id) } }

    func serverText(_ server: ServerMatcher) -> String {
        guard case .group(let id) = server else { return server.phrase }
        return hostGroups.first { $0.id == id }.map(Self.nameWithKind) ?? tr("Missing host group")
    }

    private static func nameWithKind(_ group: HostGroup) -> String {
        switch group.kind {
        case .group: tr("\(group.name) (host group)")
        case .host: tr("\(group.name) (host)")
        case .network: tr("\(group.name) (network)")
        case .range: tr("\(group.name) (range)")
        case .application: tr("\(group.name) (own application)")
        }
    }
}
