import Foundation
import ENGFCore

extension AppModel {
    @discardableResult
    public func addHostGroup(name: String, entries: [String] = [], kind: HostGroup.Kind = .group, ports: [String] = []) -> HostGroup {
        let several = kind == .group || kind == .application
        let group = HostGroup(name: name, entries: several ? cleaned(entries) : Array(entries.prefix(1)), kind: kind,
                              ports: kind == .application ? cleanedPorts(ports) : [])
        hostGroups.append(group)
        persistHostGroups()
        return group
    }

    public func updateHostGroup(_ group: HostGroup, by origin: ChangeOrigin = .user) {
        guard let i = hostGroups.firstIndex(where: { $0.id == group.id }) else { return }
        var group = group
        group.kind = hostGroups[i].kind
        let several = group.kind == .group || group.kind == .application
        if several { group.entries = cleaned(group.entries) }
        group.ports = group.kind == .application ? cleanedPorts(group.ports) : []
        group.patterns = group.kind == .application ? cleanedPatterns(group.patterns, others: hostGroups.filter { $0.id != group.id }) : []
        guard several || group.isWellFormed || group.entries.isEmpty else { return }
        guard hostGroups[i] != group, RuleTightening.onlyRenames(hostGroups[i], to: group) || permitsChange(by: origin) else { return }
        hostGroups[i] = group
        persistHostGroups()
    }

    @discardableResult
    public func deleteHostGroup(_ id: UUID, deletingRules: Bool, by origin: ChangeOrigin = .user) -> Bool {
        guard hostGroups.contains(where: { $0.id == id }) else { return false }
        let targeting = rules(targetingHostGroup: id)
        if !targeting.isEmpty {
            guard deletingRules, deleteRules(targeting.map(\.id), by: origin) else { return false }
        }
        hostGroups.removeAll { $0.id == id }
        persistHostGroups()
        return true
    }

    public func rules(targetingHostGroup id: UUID) -> [Rule] { rules.filter { $0.condition.server == .group(id) } }

    func serverText(_ server: ServerMatcher) -> String {
        guard case .group(let id) = server else { return server.phrase }
        return hostGroups.first { $0.id == id }.map { "\($0.name) (\($0.kind.title.lowercased()))" } ?? "Missing host group"
    }

    private func cleanedPatterns(_ patterns: [BytePattern], others: [HostGroup]) -> [BytePattern] {
        let room = max(0, BytePattern.maximumInConfiguration - others.reduce(0) { $0 + $1.patterns.count })
        var seen = Set<BytePattern>()
        let valid = patterns.filter { $0.problem == nil && seen.insert($0).inserted }
        return Array(valid.prefix(min(BytePattern.maximumPerObject, room)))
    }

    private func cleaned(_ entries: [String]) -> [String] {
        var seen = Set<String>()
        let valid = entries.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { HostGroup.isValid($0) && seen.insert($0).inserted }
        return Array(valid.prefix(HostGroup.maxEntries))
    }

    func persistHostGroups() {
        pushConfiguration()
        guard let data = try? JSONEncoder().encode(hostGroups) else { return }
        persist(.setting(StoreKey.hostGroups, String(decoding: data, as: UTF8.self)))
    }
}
