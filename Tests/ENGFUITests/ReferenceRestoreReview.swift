import Foundation
import ENGFCore
@testable import ENGFUI

extension AppModel {
    func referenceWhatRestoreWeakens(_ backup: SettingsBackup, takingEverything: Bool) -> [String] {
        let taken = takingEverything ? settings.takingEverything(from: backup.settings) : backup.settings.keepingLocal(from: settings)
        var found = settings.loweredProtection(by: taken) + referenceWeakenedProfiles(in: backup, switching: taken.switchProfilesAutomatically) + AppModel.deniesLeftOut(of: backup.settings, by: taken)

        let theirOrder = backup.stored([UUID].self, StoreKey.evaluationOrder)
        if (theirOrder == nil) != (evaluationOrder == nil) { found.append(theirOrder == nil ? tr("rules by precedence instead of top to bottom") : tr("rules top to bottom instead of by precedence")) }
        let theirSections = backup.stored([RuleSeparator].self, StoreKey.ruleSeparators) ?? []
        let held = Set(rules.map(\.id)).union(blocklists.map(\.id)).union(groups.map(\.id))
        let off = theirSections.count { theirs in
            guard !theirs.isActive else { return false }
            return ruleSeparators.first { $0.id == theirs.id }?.isActive ?? !held.isDisjoint(with: theirs.members.union(theirs.heldGroups))
        }
        if off > 0 { found.append(tr("rule sections switched off (\(off))")) }

        let groupsOff = backup.groups.count { theirs in
            groups.contains { $0.id == theirs.id && $0.isEnabled && isHere($0.machineID) } && !(theirs.isEnabled && isHere(theirs.machineID))
        }
        if groupsOff > 0 { found.append(tr("rule groups switched off (\(groupsOff))")) }

        let theirRules = backup.values[StoreKey.customAlertRules].map { CustomAlertRuleJSON.importRules($0).0 } ?? []
        let lost = customRules.rules.count { rule in
            rule.isEnabled && !theirRules.contains { $0.id == rule.id && $0.isEnabled && $0.severity >= rule.severity && $0.matchMode == rule.matchMode && $0.clauses == rule.clauses }
        }
        if lost > 0 { found.append(tr("fewer custom alert rules (\(lost))")) }

        guard takingEverything else { return found }
        let theirs = (backup.stored([String: DetectionPolicy].self, StoreKey.detectionPolicies) ?? [:]).filter { $0.value != DetectionPolicy() }
        if DetectionPolicy.stricter(local: theirs, file: detectionPolicies) != theirs || DetectionPolicy.stricter(local: detectionPolicies, file: theirs) != theirs { found.append(tr("weaker answers to findings")) }
        let theirHosts = (backup.stored([HostsProfile].self, StoreKey.hostsProfiles) ?? []).first(where: \.isEnabled)
        if theirHosts?.content != activeHostsProfile?.content { found.append(theirHosts.map { tr("the hosts file of the profile \($0.name)") } ?? tr("no hosts profile")) }
        return found
    }

    private func referenceWeakenedProfiles(in backup: SettingsBackup, switching: Bool) -> [String] {
        var found: [String] = []
        let ordered = Self.withSingleFallback(backup.profiles.sorted { $0.sortOrder < $1.sortOrder })
        let nextID = profileAfterRestore(backup)?.id
        let theirSchedules = backup.stored([Schedule].self, StoreKey.schedules) ?? []
        let switchesOtherwise = switching && (!settings.switchProfilesAutomatically || nextID != activeProfileID
            || Set(theirSchedules) != Set(schedules)
            || ordered.filter(appliesHere).map(\.switchingOnly) != profiles.filter(appliesHere).sorted { $0.sortOrder < $1.sortOrder }.map(\.switchingOnly))
        let review = ReferenceProfileReview(mine: blocklists.filter { isHere($0.machineID) }, mySections: ruleSeparators,
                                   theirs: backup.blocklists.filter { isHere($0.machineID) }, theirSections: backup.stored([RuleSeparator].self, StoreKey.ruleSeparators) ?? [],
                                   theirRules: backup.rules, myGroups: Set(groups.map(\.id)), theirGroups: Set(backup.groups.map(\.id)))
        var reported: Set<UUID> = []
        for profile in ordered where profile.id == nextID || appliesHere(profile) {
            let count = found.count
            defer { if found.count > count { reported.insert(profile.id) } }
            let mine = profiles.first { $0.id == profile.id }
            let isNext = profile.id == nextID && profile.id != activeProfileID
            let switchesOn = switchesOtherwise && profile.switchesOnByItself(isBound: !networks(of: profile.id).isEmpty)
            let changes = mine.map { review.weakening(profile, instead: $0) } ?? []
            let instead = isNext || switchesOn ? activeProfile.map { review.weakening(profile, instead: $0) } ?? [] : []
            if profile.loosensProtection && isNext {
                found.append(tr("switching to the looser profile \(profile.title)"))
            } else if profile.loosensProtection && mine?.loosensProtection != true {
                found.append(tr("the looser profile \(profile.title)"))
            } else if !changes.isEmpty {
                found.append(tr("the profile \(profile.title) with \(changes.joined(separator: tr(" and ")))"))
            } else if profile.loosensProtection && switchesOn {
                found.append(tr("the looser profile \(profile.title) switching on by itself"))
            } else if !instead.isEmpty {
                found.append(tr("switching to the profile \(profile.title) with \(instead.joined(separator: tr(" and ")))"))
            }
        }
        guard settings.switchProfilesAutomatically, let fallback = ordered.first(where: \.isFallback) else { return found }
        func conditions(_ profile: Profile) -> Profile { var copy = profile.switchingOnly; copy.sortOrder = 0; return copy }
        for mine in profiles where appliesHere(mine) && !(mine.isFallback && reported.contains(fallback.id)) && mine.switchesOnByItself(isBound: !networks(of: mine.id).isEmpty) {
            let theirs = ordered.first { $0.id == mine.id }
            let isMoved = theirs.map(conditions) != conditions(mine)
                || mine.scheduleID.map { id in theirSchedules.first { $0.id == id } != schedules.first { $0.id == id } } ?? false
            let before = Set(Self.rivals(of: mine, in: profiles.filter(appliesHere)).map(\.id))
            let isOvertaken = switching && Self.rivals(of: mine, in: ordered.filter(appliesHere)).contains { !before.contains($0.id) && !review.weakening($0, instead: mine).isEmpty }
            guard isOvertaken || !switching || isMoved, isOvertaken || !review.weakening(fallback, instead: mine).isEmpty else { continue }
            found.append(tr("the stricter profile \(mine.title) not switching on as it does now"))
        }
        return found
    }

    private static func rivals(of profile: Profile, in list: [Profile]) -> [Profile] {
        let sorted = list.sorted { $0.sortOrder < $1.sortOrder }
        let anywhere = sorted.filter { other in
            other.id != profile.id && ((other.scheduleID != nil && other.isSchedulePaused != true) || other.dailyDataLimit != nil
                || (other.autoSwitch && other.activatesWithoutVPN == true))
        }
        return anywhere + sorted.prefix { $0.id != profile.id }.filter { other in
            other.autoSwitch && !other.isFallback && (!Set(other.wifiNetworks).isDisjoint(with: profile.wifiNetworks)
                || (other.activatesOnEthernet && profile.activatesOnEthernet)
                || [\Profile.activatesOnHotspot, \.activatesWithVPN, \.activatesWithoutVPN].contains { other[keyPath: $0] == true && profile[keyPath: $0] == true })
        }
    }
}

private extension SettingsBackup {
    func stored<Value: Decodable>(_ type: Value.Type, _ key: String) -> Value? {
        values[key].flatMap { try? JSONDecoder().decode(type, from: Data($0.utf8)) }
    }
}

@MainActor private struct ReferenceProfileReview {
    var mine: [Blocklist], mySections: [RuleSeparator]
    var theirs: [Blocklist], theirSections: [RuleSeparator]
    var theirRules: [Rule]
    var myGroups: Set<UUID>, theirGroups: Set<UUID>

    func weakening(_ profile: Profile, instead current: Profile) -> [String] {
        var found = profile.opensMore(than: current)
        let kept = Self.active(profile, theirs, theirSections)
        let lost = Self.active(current, mine, mySections).count { list in !kept.contains { Self.covers($0, list) } }
        if lost > 0 { found.append(tr("fewer blocklists (\(lost))")) }
        let known = myGroups.intersection(theirGroups)
        let off = current.enabledGroupIDs.subtracting(profile.enabledGroupIDs).intersection(known)
        let on = profile.enabledGroupIDs.subtracting(current.enabledGroupIDs).intersection(known)
        if theirRules.contains(where: { $0.isEnabled && (($0.action != .allow && off.contains($0.groupID)) || ($0.action == .allow && on.contains($0.groupID))) }) {
            found.append(tr("other rule groups"))
        }
        return found
    }

    private struct ActiveList { var list: Blocklist; var isScheduled: Bool }

    private static func active(_ profile: Profile, _ lists: [Blocklist], _ sections: [RuleSeparator]) -> [ActiveList] {
        lists.compactMap { list in
            let section = sections.holder(of: list.id)
            guard list.isEnabled, profile.enabledBlocklistIDs.contains(list.id), section?.isActive != false else { return nil }
            return ActiveList(list: list, isScheduled: section?.scheduleID != nil)
        }
    }

    private static func covers(_ theirs: ActiveList, _ mine: ActiveList) -> Bool {
        let (a, b) = (theirs.list, mine.list)
        guard a.id == b.id || (a.name == b.name && isSameSource(a.source, b.source)) else { return false }
        return (a.scope == .allApps || b.scope == a.scope) && (!theirs.isScheduled || mine.isScheduled)
    }

    private static func isSameSource(_ a: BlocklistSource, _ b: BlocklistSource) -> Bool {
        if case .builtIn = a, case .builtIn = b { return true }
        return a == b
    }
}
