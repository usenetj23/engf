import Foundation
import ENGFCore

extension AppModel {
    public func exportRulesJSON(withStatistics: Bool = true, only: Set<UUID>? = nil) throws -> Data {
        var exportable = rules.filter { !$0.lifetime.endsWithSession && only?.contains($0.id) != false }
        if !withStatistics {
            exportable = exportable.map { var r = $0; r.matchCount = 0; r.lastMatchedAt = nil; return r }
        }
        let ids = Set(exportable.map(\.id))
        let order = evaluationOrder?.filter { id in ids.contains(id) || blocklists.contains { $0.id == id } }
        let names = order.map { order in
            Dictionary(uniqueKeysWithValues: blocklists.filter { order.contains($0.id) }.map { ($0.id.uuidString, $0.name) })
        }
        let used = Set(exportable.flatMap(\.objectIDs))
        let usedSchedules = Set(exportable.compactMap(\.scheduleID))
        let whole = only == nil
        return try RulesArchive(groups: whole ? groups : groups.filter { g in exportable.contains { $0.groupID == g.id } },
                                rules: exportable,
                                appGroups: whole ? appGroups : appGroups.filter { used.contains($0.id) },
                                hostGroups: whole ? hostGroups : hostGroups.filter { used.contains($0.id) },
                                portGroups: whole ? portGroups : portGroups.filter { used.contains($0.id) },
                                separators: whole ? archivedSeparators(rules: ids) : [], order: order, listNames: names,
                                schedules: schedules.filter { whole ? !scheduleUses($0.id).isEmpty : usedSchedules.contains($0.id) }).encoded()
    }

    @discardableResult
    public func importRules(from data: Data, mode importMode: RulesImportMode = .merge) throws -> RulesImportSummary {
        try requireUnlocked(for: importMode)
        let archive = try RulesArchive.decode(data)
        addMissingSchedules(archive.schedules ?? [])
        let subscriptions = ruleSubscriptions
        let summary = importMode == .replace ? replaceRules(with: archive) : mergeRules(from: archive)
        clearSyncDeletions(for: rules.map(\.id))
        dropOrphanedRuleSubscriptions()
        reconcileNewAppRules()
        pushConfiguration()
        if ruleSubscriptions != subscriptions { startRuleHistoryAnew() }
        return summary
    }

    func requireUnlocked(for importMode: RulesImportMode) throws {
        guard importMode == .replace, isSettingsLocked else { return }
        throw Self.blocklistError(6, isManaged ? "An administrator must unlock eNGF settings to replace the rules."
                                               : "Unlock eNGF settings with Touch ID or your password to replace the rules.")
    }

    private func replaceRules(with archive: RulesArchive) -> RulesImportSummary {
        let groupsBefore = Set(groups.map(\.id)), rulesBefore = Set(rules.map(\.id))
        groups = archive.groups.enumerated().map { place, group in
            var placed = group
            placed.sortOrder = place
            return placed
        }
        rules = archive.rules
        appGroups = archive.appGroups
        hostGroups = archive.hostGroups ?? []
        persistHostGroups()
        portGroups = archive.portGroups ?? []
        persistPortGroups()
        let fromFile = Set(groups.map(\.id))
        let new = fromFile.subtracting(groupsBefore)
        for id in profiles.map(\.id) {
            editProfile(id, by: .app) { $0.enabledGroupIDs = $0.enabledGroupIDs.intersection(fromFile).union(new) }
        }
        let settings = followReplacedRules(before: rulesBefore) ? ruleSubscriptionsText.map { [StoreKey.ruleSubscriptions: $0] } : nil
        persist(.replaceRules(groups: groups, rules: rules, settings: settings ?? [:]))
        persist(.appGroups(appGroups))
        return RulesImportSummary(addedRules: rules.count, skippedRules: 0, addedGroups: groups.count,
                                  evaluationNote: restoreLayout(from: archive))
    }

    private func mergeRules(from archive: RulesArchive) -> RulesImportSummary {
        var groupHere: [UUID: UUID] = [:]
        var addedGroups: Set<UUID> = []
        for group in archive.groups {
            if let match = groups.first(where: { $0.id == group.id || $0.name == group.name }) {
                groupHere[group.id] = match.id
                continue
            }
            var added = group
            added.sortOrder = nextGroupSlot
            appendGroup(added)
            enableInActiveProfile(group: added.id)
            groupHere[group.id] = added.id
            addedGroups.insert(added.id)
        }
        let known = Set(rules.map(\.id))
        let incoming = archive.rules.filter { !known.contains($0.id) }
        for group in archive.appGroups where !appGroups.contains(where: { $0.id == group.id }) {
            appGroups.append(group)
            persist(.appGroups([group]))
        }
        let added = (archive.hostGroups ?? []).filter { g in !hostGroups.contains { $0.id == g.id } }
        if !added.isEmpty {
            hostGroups += added
            persistHostGroups()
        }
        let addedPorts = (archive.portGroups ?? []).filter { g in !portGroups.contains { $0.id == g.id } }
        if !addedPorts.isEmpty {
            portGroups += addedPorts
            persistPortGroups()
        }
        var ends: [UUID: Int] = [:]
        let appended = incoming.map { rule in
            var placed = rule
            placed.groupID = groupHere[rule.groupID] ?? rule.groupID
            placed.sortOrder = ends[placed.groupID] ?? endOfGroup(placed.groupID)
            ends[placed.groupID] = placed.sortOrder + 1
            return placed
        }
        rules += appended
        persist(.rules(appended))
        let note = mergeLayout(from: archive, added: Set(incoming.map(\.id)), addedGroups: addedGroups, groupIDs: groupHere)
        return RulesImportSummary(addedRules: appended.count, skippedRules: archive.rules.count - incoming.count,
                                  addedGroups: addedGroups.count, evaluationNote: note)
    }
}

public struct RuleFileImportSummary: Sendable {
    public var addedRules: Int
    public var addedBlocklists: Int
    public var updatedBlocklists: Int
    public var listEntries: Int
    public var skippedRules: Int
    public var addedGroups: Int
    public var warnings: [String]

    public init(addedRules: Int = 0, addedBlocklists: Int = 0, updatedBlocklists: Int = 0,
                listEntries: Int = 0, skippedRules: Int = 0, addedGroups: Int = 0, warnings: [String] = []) {
        self.addedRules = addedRules; self.addedBlocklists = addedBlocklists
        self.updatedBlocklists = updatedBlocklists; self.listEntries = listEntries
        self.skippedRules = skippedRules; self.addedGroups = addedGroups; self.warnings = warnings
    }
}

extension AppModel {

    @discardableResult
    public func importRuleFile(from data: Data) throws -> RuleFileImportSummary {
        try importRuleFile(try RuleFileImport.parse(data))
    }

    @discardableResult
    public func importRuleFile(_ result: RuleFileImport.Result) throws -> RuleFileImportSummary {
        var summary = RuleFileImportSummary(skippedRules: result.skippedRules, warnings: result.warnings)

        let importsDir = (store.url?.deletingLastPathComponent() ?? Store.defaultURL().deletingLastPathComponent())
            .appendingPathComponent("imports", isDirectory: true)
        let writeFiles = store.url != nil
        if writeFiles {
            try FileManager.default.createDirectory(at: importsDir, withIntermediateDirectories: true)
        }
        for lb in result.blocklists where !lb.entries.isEmpty {
            let fileURL = importsDir.appendingPathComponent(Self.safeListFileName(lb.name))
            if writeFiles {
                try lb.entries.map(\.value).joined(separator: "\n").write(to: fileURL, atomically: true, encoding: .utf8)
            }
            if let idx = blocklists.firstIndex(where: { $0.source == .imported(path: fileURL.path) }) {
                blocklists[idx].entries = lb.entries
                blocklists[idx].updatedAt = Date()
                persist(.blocklist(blocklists[idx], withEntries: true))
                summary.updatedBlocklists += 1
            } else {
                appendBlocklist(Blocklist(name: lb.name, summary: "Imported from a rule file",
                                          source: .imported(path: fileURL.path), entries: lb.entries))
                summary.addedBlocklists += 1
            }
            summary.listEntries += lb.entries.count
        }

        let group: RuleGroup
        if let existing = groups.first(where: { $0.name == result.group.name }) {
            group = existing
        } else {
            var g = result.group
            g.sortOrder = nextGroupSlot
            appendGroup(g)
            enableInActiveProfile(group: g.id)
            group = g
            summary.addedGroups = 1
        }

        struct RuleIdentity: Hashable { let action: RuleAction; let condition: RuleCondition; let isEnabled: Bool; let isPriority: Bool }
        var known = Set(rules.filter { $0.groupID == group.id }
            .map { RuleIdentity(action: $0.action, condition: $0.condition, isEnabled: $0.isEnabled, isPriority: $0.isPriority) })
        var nextSort = endOfGroup(group.id)
        var newRules: [Rule] = []
        for var r in result.rules {
            r.groupID = group.id
            if let issue = validate(r).first {
                summary.skippedRules += 1
                summary.warnings.append("\(r.title(appGroups: appGroups)): \(issue): skipped")
                continue
            }
            guard known.insert(RuleIdentity(action: r.action, condition: r.condition, isEnabled: r.isEnabled, isPriority: r.isPriority)).inserted else {
                summary.skippedRules += 1; continue
            }
            r.sortOrder = nextSort; nextSort += 1
            newRules.append(r)
        }
        rules.append(contentsOf: newRules)
        persist(.rules(newRules))
        summary.addedRules = newRules.count
        pushConfiguration()
        return summary
    }

    static func safeListFileName(_ name: String) -> String {
        let slug = name.lowercased()
            .components(separatedBy: CharacterSet.alphanumerics.inverted)
            .filter { !$0.isEmpty }
            .joined(separator: "-")
        return (slug.isEmpty ? "imported-list" : slug) + ".txt"
    }
}
