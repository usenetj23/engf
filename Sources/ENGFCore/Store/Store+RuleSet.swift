import Foundation

public struct RuleSetWrite: Sendable {
    public var groups: [RuleGroup]
    public var rules: [Rule]
    public var appGroups: [AppGroup]
    public var profiles: [Profile]
    public var settings: [String: String]

    public init(groups: [RuleGroup], rules: [Rule], appGroups: [AppGroup], profiles: [Profile] = [], settings: [String: String] = [:]) {
        (self.groups, self.rules, self.appGroups, self.profiles, self.settings) = (groups, rules, appGroups, profiles, settings)
    }
}

extension Store {
    public func replaceRules(_ set: RuleSetWrite) throws {
        let refused = (refusedGroups, refusedRuleGroups, narrowedGroups, widenedGroups, waitingRules, isSetRefused)
        do {
            try copySetupBeforeWriting()
            (refusedGroups, refusedRuleGroups, narrowedGroups, widenedGroups, waitingRules, isSetRefused) = ([], [], [], [], [:], false)
            try savingSetup { try write(set) }
            noteUnsaved()
        } catch {
            (refusedGroups, refusedRuleGroups, narrowedGroups, widenedGroups, waitingRules, _) = refused
            isSetRefused = true
            holdBackSaved(set)
            noteUnsaved()
            var missing = error as? SetupCopyMissing ?? SetupCopyMissing(reason: error, isAboutCopy: false)
            missing.isWholeSet = true
            throw missing
        }
        checkWritten(.appGroups, set.appGroups, .appGroup)
    }

    private func write(_ set: RuleSetWrite) throws {
        let gone = Set(try savedAppGroups().map(\.id)).subtracting(set.appGroups.map(\.id))
        if !set.appGroups.isEmpty { try db.save(.appGroups, encoder.encode(set.appGroups)) }
        try db.replaceRules(groups: encoder.encode(set.groups), rules: encoder.encode(set.rules))
        checkWritten(.ruleGroups, set.groups, .ruleGroup)
        checkWritten(.rules, set.rules, .rule)
        if !gone.isEmpty { try db.delete(.appGroups, Array(gone)) }
        try save(profiles: set.profiles)
        for (key, value) in set.settings { try setSetting(key, value) }
    }

    func savedAppGroups() throws -> [AppGroup] {
        try db.query(.anyAppGroups, []) { try? decoder.decode(AppGroup.self, from: $0.data(0)) }.compactMap(\.self)
    }

    private func savedProfiles() throws -> [Profile] {
        try db.query(.anyProfiles, []) { try? decoder.decode(Profile.self, from: $0.data(0)) }.compactMap(\.self)
    }

    private func holdBackSaved(_ set: RuleSetWrite) {
        do {
            let saved = try allSavedRules(), before = Dictionary(saved.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            let now = Dictionary(set.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            let holdsMore = set.rules.contains { rule in rule.holdsBack && before[rule.id].map { RuleTightening.mayLoosen(rule, to: $0) } ?? true }
            let isAll = try holdsMore || !isSameAround(set)
            let loose = saved.filter { rule in rule.mayAllow && (isAll || now[rule.id].map { RuleTightening.mayLoosen($0, to: rule) } ?? true) }
            try write(rules: loose.map(\.withoutAllowing), without: nil)
        } catch {
            storeLog.error("Rules of a set that is not saved stay as they are: \(String(describing: error), privacy: .public)")
        }
    }

    private func isSameAround(_ set: RuleSetWrite) throws -> Bool {
        let nothing: Set<String?> = [nil, "", "[]", "{}"]
        for (key, value) in set.settings {
            let saved = try setting(key)
            if saved != value, !nothing.contains(saved) || !nothing.contains(value) { return false }
        }
        let groups = Dictionary(try savedAppGroups().map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let on = Dictionary(try savedProfiles().map { ($0.id, $0.enabledGroupIDs) }, uniquingKeysWith: { first, _ in first })
        return set.appGroups.allSatisfy { groups[$0.id] == $0 } && set.profiles.allSatisfy { on[$0.id] == $0.enabledGroupIDs }
    }

    func groupsKeptOn() throws -> (UUID) -> Set<UUID> {
        guard isSetRefused else { return { _ in [] } }
        let rules = try allSavedRules()
        let holding = Set(rules.filter(\.holdsBack).map(\.groupID)).subtracting(rules.filter(\.mayAllow).map(\.groupID))
        let on = Dictionary(try savedProfiles().map { ($0.id, $0.enabledGroupIDs) }, uniquingKeysWith: { first, _ in first })
        return { on[$0] ?? holding }
    }
}
