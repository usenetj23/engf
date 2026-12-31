import Foundation

extension Store {
    private var hasCopy: Bool {
        if writesWithoutCopy { return true }
        if !isCopyMissing { try? copySetupBeforeWriting() }
        return !isCopyMissing
    }

    func put(rules: [Rule]) throws {
        guard !rules.isEmpty else { return }
        guard hasCopy else { return try putAsSwift(rules: rules) }
        try db.save(.rules, encoder.encode(rules))
    }

    func put(groups: [RuleGroup]) throws {
        guard !groups.isEmpty else { return }
        guard hasCopy else { return try putAsSwift(groups: groups) }
        try db.save(.ruleGroups, encoder.encode(groups))
    }

    func put(profiles: [Profile]) throws {
        guard !profiles.isEmpty else { return }
        guard hasCopy else { return try putAsSwift(profiles: profiles) }
        try db.save(.profiles, encoder.encode(profiles))
    }

    func remove(_ table: StoreDatabase.Table, _ ids: [UUID]) throws {
        guard !ids.isEmpty else { return }
        guard hasCopy else { return try removeAsSwift(table, ids) }
        try db.delete(table, ids)
    }

    func put(setting key: String, _ value: String) throws {
        guard hasCopy else { return try putAsSwift(setting: key, value) }
        try db.save(setting: key, value)
    }

    func move(setting key: String, _ change: StoreDatabase.SettingMove) throws {
        guard hasCopy else { return try moveAsSwift(setting: key, change) }
        try db.move(setting: key, change)
    }

    func putAsSwift(setting key: String, _ value: String) throws {
        try db.run(.saveSetting, [.text(key), .text(value)])
    }

    func moveAsSwift(setting key: String, _ change: StoreDatabase.SettingMove) throws {
        let copy = Self.unreadableKey(key)
        func copied(_ from: String, to: String) throws {
            try db.run(.copyAside, [.text(from), .text(to)])
        }
        func delete(_ key: String) throws { try db.run(.deleteSetting, [.text(key)]) }
        switch change {
        case .delete: try delete(key)
        case .aside: try copied(key, to: copy)
        case .accept: break
        case .back: try db.transaction { try copied(copy, to: key); try delete(copy) }
        }
    }

    func putAsSwift(rules: [Rule]) throws {
        try db.transaction {
            for r in rules {
                try db.run(.saveRule,
                           [.text(r.id.uuidString), .text(r.groupID.uuidString), .int(r.sortOrder), .bool(r.isEnabled), .blob(try encoder.encode(r))])
            }
        }
    }

    func putAsSwift(groups: [RuleGroup]) throws {
        try db.transaction {
            for g in groups {
                try db.run(.saveRuleGroup,
                           [.text(g.id.uuidString), .int(g.sortOrder), .blob(try encoder.encode(g))])
            }
        }
    }

    func putAsSwift(profiles: [Profile]) throws {
        try db.transaction {
            for p in profiles {
                try db.run(.saveProfile,
                           [.text(p.id.uuidString), .int(p.sortOrder), .blob(try encoder.encode(p))])
            }
        }
    }

    func removeAsSwift(_ table: StoreDatabase.Table, _ ids: [UUID]) throws {
        try db.transaction {
            for id in ids {
                let id: [SavedValue] = [.text(id.uuidString)]
                switch table {
                case .ruleGroups:
                    try db.run(.deleteRulesOfGroup, id)
                    try db.run(.deleteRuleGroup, id)
                case .rules: try db.run(.deleteRule, id)
                case .appGroups: try db.run(.deleteAppGroup, id)
                case .profiles: try db.run(.deleteProfile, id)
                }
            }
        }
    }
}
