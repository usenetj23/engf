import Foundation

public struct ConfigurationDiff: Sendable, Equatable {
    public enum Kind: String, Sendable { case added, removed, changed }

    public struct Change: Sendable, Equatable, Identifiable {
        public var id: UUID
        public var name: String
        public var kind: Kind
        public init(id: UUID, name: String, kind: Kind) { self.id = id; self.name = name; self.kind = kind }
    }

    public struct Section: Sendable, Equatable, Identifiable {
        public var title: String
        public var changes: [Change]
        public var id: String { title }
    }

    public var sections: [Section]
    public var isEmpty: Bool { sections.allSatisfy { $0.changes.isEmpty } }
    public var changeCount: Int { sections.reduce(0) { $0 + $1.changes.count } }

    public static func between(_ old: SettingsBackup, _ new: SettingsBackup) -> ConfigurationDiff {
        let apps = old.appGroups + new.appGroups
        let sections = [
            section(stored("Rules"), old.rules, new.rules, name: { $0.displayName(appGroups: apps) },
                    same: { $0.differsOnlyInStatistics(from: $1) }),
            section(stored("Rule groups"), old.groups, new.groups, name: { $0.name }, same: { $0 == $1 }),
            section(stored("Application groups"), old.appGroups, new.appGroups, name: { $0.name }, same: { $0 == $1 }),
            section(stored("Host groups"), decode(old, StoreKey.hostGroups, as: HostGroup.self), decode(new, StoreKey.hostGroups, as: HostGroup.self),
                    name: { $0.name }, same: { $0 == $1 }),
            section(stored("Port groups"), decode(old, StoreKey.portGroups, as: PortGroup.self), decode(new, StoreKey.portGroups, as: PortGroup.self),
                    name: { $0.name }, same: { $0 == $1 }),
            section(stored("Schedules"), decode(old, StoreKey.schedules, as: Schedule.self), decode(new, StoreKey.schedules, as: Schedule.self),
                    name: { $0.name }, same: { $0 == $1 }),
            section(stored("Profiles"), old.profiles, new.profiles, name: { $0.name }, same: { $0 == $1 }),
            section(stored("Blocklists"), old.blocklists, new.blocklists, name: { $0.name },
                    same: { $0.name == $1.name && $0.isEnabled == $1.isEnabled && $0.scope == $1.scope && $0.source == $1.source
                        && $0.entryCount == $1.entryCount }),
        ]
        return ConfigurationDiff(sections: sections.filter { !$0.changes.isEmpty })
    }

    private static func decode<T: Decodable>(_ backup: SettingsBackup, _ key: String, as: T.Type) -> [T] {
        guard let raw = backup.values[key], let items = try? JSONDecoder().decode([T].self, from: Data(raw.utf8)) else { return [] }
        return items
    }

    private static func section<T: Identifiable>(_ title: String, _ old: [T], _ new: [T], name: (T) -> String,
                                                 same: (T, T) -> Bool) -> Section where T.ID == UUID {
        let before = Dictionary(old.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let after = Dictionary(new.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var changes: [Change] = []
        for item in new {
            if let previous = before[item.id] {
                if !same(previous, item) { changes.append(Change(id: item.id, name: name(item), kind: .changed)) }
            } else {
                changes.append(Change(id: item.id, name: name(item), kind: .added))
            }
        }
        for item in old where after[item.id] == nil { changes.append(Change(id: item.id, name: name(item), kind: .removed)) }
        let order: [Kind: Int] = [.added: 0, .changed: 1, .removed: 2]
        changes.sort { (order[$0.kind]!, $0.name.lowercased()) < (order[$1.kind]!, $1.name.lowercased()) }
        return Section(title: title, changes: changes)
    }
}

extension ConfigurationDiff.Kind: Hashable {}
