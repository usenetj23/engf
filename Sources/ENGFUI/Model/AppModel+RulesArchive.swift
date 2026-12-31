import Foundation
import ENGFCore

extension AppModel {
    public func exportRulesJSON(withStatistics: Bool = true, only: Set<UUID>? = nil) throws -> Data {
        try requireReadableStore()
        var exportable = rules.filter { !$0.lifetime.endsWithSession && only?.contains($0.id) != false }
        if !withStatistics {
            exportable = exportable.map { var r = $0; r.matchCount = 0; r.lastMatchedAt = nil; return r }
        }
        let ids = Set(exportable.map(\.id))
        let order = evaluationOrder?.filter { id in ids.contains(id) || blocklists.contains { $0.id == id } }
        let names = order.map { order in
            Dictionary(blocklists.filter { order.contains($0.id) }.map { ($0.id.uuidString, $0.name) }, uniquingKeysWith: { first, _ in first })
        }
        let used = Set(exportable.flatMap(\.objectIDs)).union(Self.groups(named: exportable, among: appGroups))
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
        let subscriptions = ruleSubscriptions
        let summary = try changeRulesTogether {
            let summary = try importMode == .replace ? savingRuleSet { try replaceRules(with: archive) } : mergeRules(from: archive)
            clearSyncDeletions(for: rules.map(\.id))
            dropOrphanedRuleSubscriptions()
            reconcileNewAppRules()
            return summary
        }
        if ruleSubscriptions != subscriptions { startRuleHistoryAnew() }
        return summary
    }

    func requireUnlocked(for importMode: RulesImportMode) throws {
        guard importMode == .replace, isSettingsLocked else { return }
        throw Self.blocklistError(6, isManaged ? tr("An administrator must unlock eNGF settings to replace the rules.")
                                               : tr("Unlock eNGF settings with Touch ID or your password to replace the rules."))
    }

    private func takeObjects(_ commands: [LiveSetup.Command]) throws {
        switch changeSetup(commands, mayLoosen: { !isSettingsLocked }) {
        case .done: return
        case .declined: throw Self.blocklistError(6, isManaged ? tr("An administrator must unlock eNGF settings to change this.")
                                                                : tr("Unlock eNGF settings with Touch ID or your password to change this."))
        case .refused(let message): throw Self.blocklistError(7, message ?? tr("Some saved items could not be read"))
        }
    }

    private func replaceRules(with archive: RulesArchive) throws -> RulesImportSummary {
        let used = Set(archive.rules.flatMap(\.objectIDs))
        try noteLayout {
            try takeObjects([
                .addMissing(archive.schedules ?? [], namings),
                .replace(Self.replacing(portGroups, with: archive.portGroups ?? [], keeping: used)),
                .replace(Self.replacing(hostGroups, with: archive.hostGroups ?? [], keeping: used)),
                .replace(Self.replacing(appGroups, with: archive.appGroups, keeping: used.union(Self.groups(named: archive.rules, among: appGroups, unless: archive.appGroups)))),
            ])
        }
        let groupsBefore = Set(groups.map(\.id)), rulesBefore = Set(rules.map(\.id))
        groups = archive.groups.enumerated().map { place, group in
            var placed = group
            placed.sortOrder = place
            return placed
        }
        rules = archive.rules.map(Scanners.chosen)
        let fromFile = Set(groups.map(\.id))
        let new = fromFile.subtracting(groupsBefore)
        for id in profiles.map(\.id) {
            editProfile(id, by: .app) { $0.enabledGroupIDs = $0.enabledGroupIDs.intersection(fromFile).union(new) }
        }
        followReplacedRules(before: rulesBefore)
        return RulesImportSummary(addedRules: rules.count, skippedRules: 0, addedGroups: groups.count,
                                  evaluationNote: restoreLayout(from: archive))
    }

    private static func replacing<Group: Identifiable>(_ here: [Group], with theirs: [Group], keeping used: Set<UUID>) -> [Group] where Group.ID == UUID {
        let known = Set(theirs.map(\.id))
        return theirs + here.filter { used.contains($0.id) && !known.contains($0.id) }
    }

    static func groups(named rules: [Rule], among here: [AppGroup], unless theirs: [AppGroup] = []) -> Set<UUID> {
        let tags = Set(rules.compactMap { if case .tag(let tag) = $0.condition.app { AppGroup.normalizedTag(tag) } else { nil } }).subtracting(theirs.flatMap(\.tags))
        return Set(here.filter { !tags.isDisjoint(with: $0.tags) }.map(\.id))
    }

    private func mergeRules(from archive: RulesArchive) throws -> RulesImportSummary {
        let known = Set(rules.map(\.id))
        let incoming = archive.rules.filter { !known.contains($0.id) }
        try requireRoom(for: incoming.count)
        try noteLayout {
            let named = rules + incoming, sections = (archive.separators ?? []).filter { section in !ruleSeparators.contains { $0.id == section.id } }
            try takeObjects([
                .addMissing(archive.schedules ?? []) { id in
                    let here = namings(ofSchedule: id)
                    return LiveSetup.Uses(rules: here.rules + incoming.count { $0.scheduleID == id } + sections.count { $0.scheduleID == id }, profiles: here.profiles)
                },
                .addMissing(archive.appGroups) { id in LiveSetup.Uses(rules: named.count { $0.condition.app == .group(id) }) },
                .addMissing(archive.portGroups ?? []) { id in LiveSetup.Uses(rules: named.count { $0.condition.port == .group(id) }) },
                .addMissing(archive.hostGroups ?? []) { id in LiveSetup.Uses(rules: rules.count { $0.condition.server == .group(id) }) },
            ])
        }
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
        let appended = try bringRules(incoming.map { rule in
            var placed = rule
            placed.groupID = groupHere[rule.groupID] ?? rule.groupID
            return placed
        })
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
        let present = groups.first { $0.name == result.group.name }, groupID = present?.id ?? result.group.id
        struct RuleIdentity: Hashable { let action: RuleAction; let condition: RuleCondition; let isEnabled: Bool; let isPriority: Bool }
        var known = Set(rules.filter { $0.groupID == groupID }
            .map { RuleIdentity(action: $0.action, condition: $0.condition, isEnabled: $0.isEnabled, isPriority: $0.isPriority) })
        var newRules: [Rule] = []
        for var r in result.rules {
            r.groupID = groupID
            if let issue = validate(r).first {
                summary.skippedRules += 1
                summary.warnings.append(tr("\(r.title(appGroups: appGroups)): \(issue): skipped"))
                continue
            }
            guard known.insert(RuleIdentity(action: r.action, condition: r.condition, isEnabled: r.isEnabled, isPriority: r.isPriority)).inserted else {
                summary.skippedRules += 1; continue
            }
            newRules.append(r)
        }
        try requireRoom(for: newRules.count)

        let importsDir = (store.url?.deletingLastPathComponent() ?? Store.defaultURL().deletingLastPathComponent())
            .appendingPathComponent("imports", isDirectory: true)
        let writeFiles = store.url != nil
        if writeFiles {
            try FileManager.default.createDirectory(at: importsDir, withIntermediateDirectories: true)
        }
        for list in result.blocklists where !list.entries.isEmpty && !list.isBlocklist {
            summary.skippedRules += 1
            summary.warnings.append(tr("\(list.name): \(list.isEnabled ? tr("Not understood") : tr("Turned off in the file")): skipped"))
        }
        for lb in result.blocklists where lb.isBlocklist {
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
                appendBlocklist(Blocklist(name: lb.name, summary: stored("Imported from a rule file"),
                                          source: .imported(path: fileURL.path), entries: lb.entries))
                summary.addedBlocklists += 1
            }
            summary.listEntries += lb.entries.count
        }

        if present == nil {
            var g = result.group
            g.sortOrder = nextGroupSlot
            appendGroup(g)
            enableInActiveProfile(group: g.id)
            summary.addedGroups = 1
        }

        newRules = try bringRules(newRules)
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
