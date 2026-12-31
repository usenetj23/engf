import Foundation
import ENGFCore

extension AppModel {
    private struct ControlSetup {
        var objects: ControlObjects
        var profiles: [Profile], profile: Profile?
        var order: [UUID]?, subscriptions: [RuleGroupSubscription]
    }

    func controlRestorable(_ backup: SettingsBackup) -> SettingsBackup {
        var result = backup
        for index in result.blocklists.indices {
            (result.blocklists[index].checkedAt, result.blocklists[index].etag, result.blocklists[index].lastModified) = (nil, nil, nil)
        }
        let known = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for index in result.rules.indices {
            guard let modified = result.rules[index].modifiedAt else { continue }
            guard let mine = known[result.rules[index].id] else { result.rules[index].modifiedAt = nil; continue }
            if modified > mine.modifiedAt ?? mine.createdAt { result.rules[index].modifiedAt = mine.modifiedAt }
        }
        return result
    }

    func controlRestoreLines(_ backup: SettingsBackup) throws -> [String] {
        try Localization.$taskLanguage.withValue(nil) {
            let here = ControlSetup(objects: controlObjects, profiles: profiles, profile: activeProfile, order: evaluationOrder, subscriptions: ruleSubscriptions)
            let there = try setup(of: backup)
            guard let found = ControlRulesQuestion(here: settings.ruleSyncID, mine: .init(here.objects, order: here.order, profile: here.profile),
                                                   theirs: .init(there.objects, order: there.order, profile: there.profile)).answer() else { throw Self.cannotShow() }
            guard case .rules(let changes) = found else {
                throw ControlFailure(message: "The backup changes the order in which rules are read, which one question cannot show, so engfctl may not restore it. Restore it in the eNGF window.",
                                     exit: ControlExit.refused)
            }
            do {
                try checkStoredValues(backup)
                let (opened, lost) = try changedRules(changes, here, there)
                let rest = try changedObjects(here, there) + changedSections(here, there) + changedProfiles(here, there, shown: Set((opened.ids + lost.map(\.id))))
                    + changedLists(here, there) + changedSubscriptions(here, there) + changedSettings(backup) + whatRestoreWeakens(backup, takingEverything: false)
                return try Self.controlFitting { shownDenies in
                    opened.lines + (lost.isEmpty ? [] : [tr("Rules that stop blocking or block less:")] + controlLostLines(lost, in: here.objects, denies: shownDenies)) + rest
                }
            } catch is ControlRestoreReview.CannotName { throw Self.cannotShow() }
        }
    }

    private func checkStoredValues(_ backup: SettingsBackup) throws {
        func isSame<Value: Codable & Equatable>(_ key: String, _ mine: Value, _ empty: Value) -> Bool {
            guard let text = backup.values[key] else { return mine == empty }
            return (try? JSONDecoder().decode(Value.self, from: Data(text.utf8))) == mine
        }
        for key in SettingsBackup.keys where !ControlRestoreReview.harmlessValues.contains(key) {
            let isKnown = switch key {
            case StoreKey.activeProfileID, StoreKey.ruleSeparators, StoreKey.evaluationOrder, StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules,
                 StoreKey.ruleSubscriptions: true
            case StoreKey.savedEvaluationOrder: isSame(key, savedOrder ?? [], [])
            case StoreKey.separatorPlaces: isSame(key, separatorPlaces, [:])
            case StoreKey.hostsProfiles:
                HostsProfile.keepingActive(incoming: (backup.values[key].flatMap { try? JSONDecoder().decode([HostsProfile].self, from: Data($0.utf8)) }) ?? [],
                                           local: hostsProfiles) == hostsProfiles
            case StoreKey.customAlertRules:
                backup.values[key].map { text in
                    guard let theirs = try? CustomAlertRuleJSON.saved(text), theirs.rejected == customRules.rejected,
                          let exported = try? CustomAlertRuleJSON.exportRules(theirs.rules) else { return false }
                    return exported == (try? CustomAlertRuleJSON.exportRules(customRules.rules))
                } ?? (customRules.rules.isEmpty && customRules.rejected.isEmpty)
            case StoreKey.detectionPolicies:
                DetectionPolicy.stricter(local: detectionPolicies, file: backup.values[key].flatMap { try? JSONDecoder().decode([String: DetectionPolicy].self, from: Data($0.utf8)) } ?? [:])
                    == detectionPolicies
            default: false
            }
            if !isKnown { throw ControlRestoreReview.CannotName() }
        }
    }

    private func setup(of backup: SettingsBackup) throws -> ControlSetup {
        func stored<Value: Decodable>(_ type: [Value].Type, _ key: String) throws -> [Value]? {
            try backup.values[key].map { try JSONDecoder().decode(type, from: Data($0.utf8)) }
        }
        let objects: ControlObjects, order: [UUID]?, subscriptions: [RuleGroupSubscription]
        do {
            objects = ControlObjects(rules: backup.rules, groups: backup.groups, sections: try stored([RuleSeparator].self, StoreKey.ruleSeparators) ?? [],
                                     appGroups: backup.appGroups, hostGroups: try stored([HostGroup].self, StoreKey.hostGroups) ?? [],
                                     portGroups: try stored([PortGroup].self, StoreKey.portGroups) ?? [],
                                     schedules: try stored([Schedule].self, StoreKey.schedules) ?? [], blocklists: backup.blocklists)
            order = try stored([UUID].self, StoreKey.evaluationOrder)
            subscriptions = try stored([RuleGroupSubscription].self, StoreKey.ruleSubscriptions) ?? []
        } catch { throw Self.cannotShow() }
        for ids in [objects.rules.map(\.id), objects.groups.map(\.id), objects.sections.map(\.id), objects.appGroups.map(\.id), objects.hostGroups.map(\.id),
                    objects.portGroups.map(\.id), objects.schedules.map(\.id), objects.blocklists.map(\.id), backup.profiles.map(\.id)] where Set(ids).count != ids.count {
            throw Self.cannotShow()
        }
        return ControlSetup(objects: objects, profiles: backup.profiles, profile: profileAfterRestore(backup), order: order, subscriptions: subscriptions)
    }


    private func changedRules(_ changes: RestoreDifference.Rules, _ here: ControlSetup, _ there: ControlSetup) throws -> (opened: (ids: [UUID], lines: [String]), lost: [Rule]) {
        let mine = Dictionary(here.objects.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for rule in there.objects.rules { try ReservedText.check(mine[rule.id], rule) }
        for group in there.objects.groups { try ReservedText.check(group: here.objects.groups.first { $0.id == group.id }?.name, group.name) }
        let shown = changes.shown.map { there.objects.rules[$0] }
        var lines = try Self.controlLines(controlRuleLines(shown, in: there.objects))
        for rule in shown {
            let old = mine[rule.id].map { Self.sameDates($0, as: rule) }
            lines += try ControlRestoreReview.untold(old, rule, .rule) { controlRuleLines([$0], in: there.objects) }
        }
        if changes.blocking > 0 { lines.append(tr("Rules that only block: \(changes.blocking)")) }
        if changes.gone > 0 { lines.append(tr("Removed: \(tr("\(changes.gone) rules"))")) }
        return ((shown.map(\.id), lines), changes.lost.map { here.objects.rules[$0] })
    }

    private static func sameDates(_ rule: Rule, as other: Rule) -> Rule {
        var result = rule
        if abs(rule.createdAt.timeIntervalSince(other.createdAt)) < 1 { result.createdAt = other.createdAt }
        if case .until(let end) = rule.lifetime, case .until(let otherEnd) = other.lifetime, abs(end.timeIntervalSince(otherEnd)) < 1 { result.lifetime = other.lifetime }
        return result
    }


    private func changed<Model: Codable & Equatable & Identifiable>(_ old: [Model], _ new: [Model], _ kind: RestoreDifference.Kind, name: (Model) -> String, blank: (Model) -> Model,
                                                                    told: (String, Model, Model) throws -> [String]?) throws -> [String] where Model.ID == UUID {
        func lines(_ before: Model, _ after: Model) throws -> [String] {
            let fields = try ControlRestoreReview.fields(before, after, kind)
            guard !fields.isEmpty else { return [] }
            let was = try ControlRestoreReview.object(before), now = try ControlRestoreReview.object(after)
            return try fields.flatMap { try told($0, before, after) ?? ControlRestoreReview.line($0, was[$0], now[$0]) }
        }
        return try new.flatMap { item -> [String] in
            guard let before = old.first(where: { $0.id == item.id }) else { return [tr("Added: \(Self.controlQuoted(name(item)))")] + (try lines(blank(item), item)) }
            let found = try lines(before, item)
            return found.isEmpty ? [] : [Self.nameLine(name(item))] + found
        } + old.filter { mine in !new.contains { $0.id == mine.id } }.map { tr("Removed: \(Self.controlQuoted(name($0)))") }
    }

    private func texts(_ old: [String], _ new: [String]) throws -> [String] {
        let found = difference(old, new)
        guard !found.isEmpty || old.sorted() == new.sorted() else { throw ControlRestoreReview.CannotName() }
        return found
    }

    private func scheduleLines(_ old: UUID?, in here: ControlObjects, _ new: UUID?, in there: ControlObjects) throws -> [String] {
        let found = [old.map { scheduleText($0, in: here) }, new.map { scheduleText($0, in: there) }].map { $0 ?? tr("Empty") }
        guard found[0] != found[1] else { throw ControlRestoreReview.CannotName() }
        return ["\(tr("Schedule")): \(values(found[0], found[1]).joined(separator: ", "))"]
    }

    private func changedObjects(_ here: ControlSetup, _ there: ControlSetup) throws -> [String] {
        let (old, new) = (here.objects, there.objects)
        return try changed(old.groups, new.groups, .group, name: \.title, blank: { RuleGroup(id: $0.id, name: $0.name) }) { field, _, group in
            field == "isEnabled" ? [group.isEnabled ? tr("Turned on: \(Self.controlQuoted(group.title))") : tr("Turned off: \(Self.controlQuoted(group.title))")] : nil
        } + changed(old.appGroups, new.appGroups, .appGroup, name: \.name, blank: { AppGroup(id: $0.id, name: $0.name) }) { field, before, after in
            switch field {
            case "members":
                for member in after.members where !before.members.contains(member) {
                    guard try ControlRestoreReview.untold(nil, member, .appGroup, { [Self.controlProgram($0)] }).isEmpty else { throw ControlRestoreReview.CannotName() }
                }
                let found = difference(before.members.map(Self.controlProgram), after.members.map(Self.controlProgram))
                let isCosmetic = Self.plainPrograms(before.members) == Self.plainPrograms(after.members)
                guard !found.isEmpty || isCosmetic else { throw ControlRestoreReview.CannotName() }
                return found
            case "tags": return try texts(before.tags, after.tags)
            case "scheduleID": return try scheduleLines(before.scheduleID, in: old, after.scheduleID, in: new)
            default: return nil
            }
        } + changed(old.hostGroups, new.hostGroups, .hostGroup, name: \.name, blank: { HostGroup(id: $0.id, name: $0.name) }) { field, before, after in
            switch field {
            case "entries": try texts(before.entries, after.entries)
            case "ports": try texts(before.ports, after.ports).map { "\(tr("Ports")): \($0)" }
            default: nil
            }
        } + changed(old.portGroups, new.portGroups, .portGroup, name: \.name, blank: { PortGroup(id: $0.id, name: $0.name) }) { field, before, after in
            field == "entries" ? try texts(before.entries, after.entries) : nil
        } + changed(old.schedules, new.schedules, .schedule, name: \.name, blank: { Schedule(id: $0.id, name: $0.name) }) { field, before, after in
            guard field == "weekdays" || field == "windows" else { return nil }
            guard before.summary() != after.summary() else { throw ControlRestoreReview.CannotName() }
            return field == "windows" && before.weekdays != after.weekdays ? [] : values(before.summary(), after.summary())
        }
    }

    private static func plainPrograms(_ list: [AppRef]) -> Set<AppRef> {
        Set(list.map { program in
            var plain = program
            (plain.letter, plain.tileHex) = ("", "")
            return plain
        })
    }

    private func changedSections(_ here: ControlSetup, _ there: ControlSetup) throws -> [String] {
        func ids(_ setup: ControlSetup) -> Set<UUID> { Set(setup.objects.rules.map(\.id) + setup.objects.blocklists.map(\.id) + setup.objects.groups.map(\.id)) }
        let both = ids(here).intersection(ids(there))
        func plain(_ list: [RuleSeparator]) -> [RuleSeparator] {
            list.map { section in
                var result = section
                result.members.formIntersection(both)
                result.groups = section.heldGroups.intersection(both)
                result.excluded = (section.excluded ?? []).intersection(both)
                return result
            }
        }
        let (old, new) = (plain(here.objects.sections), plain(there.objects.sections))
        let kept = Set(old.map(\.id)).intersection(new.map(\.id))
        guard old.map(\.id).filter(kept.contains) == new.map(\.id).filter(kept.contains) else { throw ControlRestoreReview.CannotName() }
        return try changed(old, new, .section, name: \.name, blank: {
            var blank = RuleSeparator(id: $0.id, name: $0.name, color: $0.color)
            (blank.groups, blank.excluded) = ([], [])
            return blank
        }) { field, before, after in
            field == "scheduleID" ? try scheduleLines(before.scheduleID, in: here.objects, after.scheduleID, in: there.objects) : nil
        }
    }

    private func changedProfiles(_ here: ControlSetup, _ there: ControlSetup, shown: Set<UUID>) throws -> [String] {
        var lines = try changed(here.profiles, there.profiles, .profile, name: \.name, blank: { Profile(id: $0.id, name: $0.name) }) { field, before, after in
            switch field {
            case "mode": values(before.mode.title, after.mode.title)
            case "enabledGroupIDs": try profileGroupLines(from: before.enabledGroupIDs, in: here.objects, to: after.enabledGroupIDs, in: there.objects, skipping: shown)
            case "enabledBlocklistIDs": try profileListLines(from: before.enabledBlocklistIDs, in: here.objects, to: after.enabledBlocklistIDs, in: there.objects)
            case "dnsDomainResolvers": try texts(before.dnsDomainResolvers ?? [], after.dnsDomainResolvers ?? []).map { "\(tr("Resolvers")): \($0)" }
            case "scheduleID": try scheduleLines(before.scheduleID, in: here.objects, after.scheduleID, in: there.objects)
            default: nil
            }
        }
        if let next = there.profile, next.id != here.profile?.id {
            lines += try [tr("Switch to another profile."), Self.nameLine(next.name)] + values(here.profile?.mode.title ?? mode.title, next.mode.title)
                + otherProfileValues(here.profile, next)
                + profileGroupLines(from: here.profile?.enabledGroupIDs, in: here.objects, to: next.enabledGroupIDs, in: there.objects, skipping: shown)
                + profileListLines(from: here.profile?.enabledBlocklistIDs, in: here.objects, to: next.enabledBlocklistIDs, in: there.objects)
        }
        return lines
    }

    private static func checkKnown(_ now: Set<UUID>, _ then: Set<UUID>, _ known: [UUID]) throws {
        guard then.subtracting(now).isSubset(of: known) else { throw ControlRestoreReview.CannotName() }
    }

    private func profileGroupLines(from now: Set<UUID>?, in here: ControlObjects, to then: Set<UUID>, in there: ControlObjects, skipping shown: Set<UUID>) throws -> [String] {
        func held(_ group: RuleGroup, _ setup: ControlObjects) -> [Rule] { setup.rules.filter { $0.groupID == group.id && $0.isEnabled && !shown.contains($0.id) } }
        let now = now ?? Set(here.groups.map(\.id))
        try Self.checkKnown(now, then, here.groups.map(\.id) + there.groups.map(\.id))
        return there.groups.filter { then.contains($0.id) && !now.contains($0.id) }.flatMap { group in
            [tr("Turned on: \(Self.controlQuoted(group.title))")] + controlRuleLines(held(group, there).filter { !RuleTightening.onlyBlocks($0) }, in: there, isNamed: false)
        } + there.groups.filter { now.contains($0.id) && !then.contains($0.id) }.flatMap { group in
            [tr("Turned off: \(Self.controlQuoted(group.title))")] + controlLostLines(held(group, here), in: here, denies: 0)
        }
    }

    private func profileListLines(from now: Set<UUID>?, in here: ControlObjects, to then: Set<UUID>, in there: ControlObjects) throws -> [String] {
        let now = now ?? Set(here.blocklists.map(\.id))
        try Self.checkKnown(now, then, here.blocklists.map(\.id) + there.blocklists.map(\.id))
        return there.blocklists.filter { then.contains($0.id) != now.contains($0.id) }.map { list in
            let name = Self.controlQuoted(list.name)
            return "\(then.contains(list.id) ? tr("Turned on: \(name)") : tr("Turned off: \(name)")), \(tr("\(list.entries.count) entries"))"
        }
    }

    private func changedLists(_ here: ControlSetup, _ there: ControlSetup) throws -> [String] {
        func plain(_ list: Blocklist) -> Blocklist { var copy = list; copy.entries = []; return copy }
        let mine = Dictionary(here.objects.blocklists.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let new = there.objects.blocklists.map { list in
            var written = plain(list)
            if mine[list.id]?.feedAuth == nil || mine[list.id]?.source != list.source { written.feedAuth = nil }
            return written
        }
        return try changed(here.objects.blocklists.map(plain), new, .blocklist, name: \.name, blank: { Blocklist(id: $0.id, name: $0.name, source: .imported(path: "")) }) { field, before, after in
            switch field {
            case "isEnabled": ["\(after.isEnabled ? tr("Turned on: \(Self.controlQuoted(after.name))") : tr("Turned off: \(Self.controlQuoted(after.name))")), \(tr("\(mine[after.id]?.entries.count ?? 0) entries"))"]
            case "scope": values(before.scope.title, after.scope.title)
            case "feedAuth": throw ControlRestoreReview.CannotName()
            case "dnsAnswer": values(before.dnsAnswer?.title ?? tr("Default"), after.dnsAnswer?.title ?? tr("Default"))
            default: nil
            }
        } + there.objects.blocklists.flatMap { list -> [String] in
            let old = mine[list.id]?.entries ?? BlocklistEntries()
            guard !(list.entries.count == old.count && list.entries.elementsEqual(old)) else { return [] }
            let before = Set(old.lazy.map(\.value)), after = Set(list.entries.lazy.map(\.value))
            let (came, went) = (after.subtracting(before).count, before.subtracting(after).count), name = Self.controlQuoted(list.name)
            return (went > 0 ? ["\(tr("Removed: \(name)")), \(tr("\(went) entries"))"] : []) + (came > 0 ? ["\(tr("Added: \(name)")), \(tr("\(came) entries"))"] : [])
        }
    }

    private func changedSubscriptions(_ here: ControlSetup, _ there: ControlSetup) throws -> [String] {
        guard there.subscriptions.allSatisfy(here.subscriptions.contains) else { throw ControlRestoreReview.CannotName() }
        return here.subscriptions.filter { !there.subscriptions.contains($0) }.map { tr("Removed: \($0.url.absoluteString)") }
    }

    private func changedSettings(_ backup: SettingsBackup) throws -> [String] {
        let taken = backup.settings.keepingLocal(from: settings)
        let fields = try ControlRestoreReview.fields(settings, taken, .settings)
        guard !fields.isEmpty else { return [] }
        let was = try ControlRestoreReview.object(settings), now = try ControlRestoreReview.object(taken)
        return try fields.flatMap { try ControlRestoreReview.line($0, was[$0], now[$0]) }
    }
}

struct ControlRulesQuestion: Encodable {
    var here: String
    var mine: Setup, theirs: Setup

    struct Setup: Encodable {
        var rules: [Rule]
        var managed: [UUID]
        var groups: [RuleGroup], sections: [RuleSeparator], appGroups: [AppGroup], hostGroups: [HostGroup], portGroups: [PortGroup], schedules: [Schedule]
        var listIDs: [UUID], order: [UUID]?, profile: Profile?
    }

    func answer() -> RestoreDifference.RulesAnswer? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return (try? encoder.encode(self)).flatMap(RestoreDifference.rules)
    }
}

extension ControlRulesQuestion.Setup {
    init(_ objects: AppModel.ControlObjects, order: [UUID]?, profile: Profile?) {
        self.init(rules: objects.rules, managed: objects.rules.filter(\.isManaged).map(\.id), groups: objects.groups, sections: objects.sections, appGroups: objects.appGroups,
                  hostGroups: objects.hostGroups, portGroups: objects.portGroups, schedules: objects.schedules, listIDs: objects.blocklists.map(\.id), order: order, profile: profile)
    }
}
