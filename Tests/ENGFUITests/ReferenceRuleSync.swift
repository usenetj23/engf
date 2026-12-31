import Foundation
@testable import ENGFCore

struct ReferenceRuleSync {
    let here: SyncComparison.Here, archive: RulesArchive, installation: String, now: Date

    func isHere(_ machineID: String?) -> Bool { machineID == nil || machineID == installation }

    func offer() -> SyncComparison.Offer {
        let mine = here.rules, rules = here.rules + here.passing, hostGroups = here.hostGroups
        let theirLists = (archive.hostGroups ?? []).filter { isHere($0.machineID) }
        let myStones = Dictionary(deletionsHere(rules, lists: theirLists).map { ($0.id, $0.at) }, uniquingKeysWith: { max($0, $1) })
        let known = Dictionary(mine.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var (added, changed) = Self.differences(theirs: archive.rules, mine: mine, now: now, deleted: myStones)
        let offered = Set(changed.map(\.id))
        changed += Self.stricterLists(theirs: archive.rules, mine: mine).filter { !offered.contains($0.id) }
        changed.removeAll { theirs in known[theirs.id].map { !Self.mayReplace($0, with: theirs, theirLists: theirLists, myLists: hostGroups) } ?? false }
        added.removeAll { theirs in rules.contains { RuleFolding.holds(theirs, listedIn: theirLists, $0, in: hostGroups) } }
        let deletions = Self.deletions(theirs: archive.deletedRules ?? [], mine: mine).filter { $0.action != .deny || $0.condition.server != .group($0.id) }
        let ownLists = Set((archive.rules + mine).lazy.filter { $0.condition.server == .group($0.id) }.map(\.id))
        func places<T: Identifiable>(_ found: [T], _ all: [T]) -> [Int] { found.compactMap { item in all.firstIndex { $0.id == item.id } } }
        func longer(_ action: RuleAction) -> [SyncComparison.Offer.Longer] {
            Self.extendedLists(theirRules: archive.rules, theirs: theirLists, myRules: mine, mine: hostGroups, action: action).map { list in
                let place = hostGroups.firstIndex { $0.id == list.id }!
                return .init(place: place, added: Array(list.entries.dropFirst(hostGroups[place].entries.count)))
            }
        }
        return .init(added: places(added, archive.rules), changed: places(changed, archive.rules), deletions: places(deletions, mine),
                     appGroups: places(Self.changed(theirs: archive.appGroups.filter { isHere($0.machineID) }, mine: here.appGroups), archive.appGroups),
                     hostGroups: places(Self.changed(theirs: theirLists.filter { !ownLists.contains($0.id) }, mine: hostGroups), archive.hostGroups ?? []),
                     portGroups: places(Self.changed(theirs: (archive.portGroups ?? []).filter { isHere($0.machineID) }, mine: here.portGroups), archive.portGroups ?? []),
                     blocked: longer(.deny), allowed: longer(.allow), profiles: profiles())
    }

    private func deletionsHere(_ rules: [Rule], lists: [HostGroup]) -> [RulesArchive.Tombstone] {
        let byID = Dictionary(archive.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return here.deleted.filter { stone in
            guard stone.isMerged == true, let rule = byID[stone.id], rule.action != .allow else { return true }
            return Self.isDecidedOtherwise(rule, by: rules, lists: []) || rules.contains { RuleFolding.holds(rule, listedIn: lists, $0, in: here.hostGroups) }
        }
    }

    private func profiles() -> [SyncComparison.Offer.OfferedProfile] {
        (archive.profiles ?? []).enumerated().compactMap { place, theirs in
            guard let mine = here.profiles.first(where: { $0.id == theirs.id }) else {
                let taken = followingGroups(mapped(theirs), before: nil)
                return .init(place: place, isNew: true, needsLook: theirs.loosensProtection, groups: taken.enabledGroupIDs, lists: taken.enabledBlocklistIDs)
            }
            let ids = Set(archive.groups.map(\.id)), names = Set(archive.groups.map(\.name))
            let known = Set(here.groups.filter { ids.contains($0.id) || names.contains($0.name) }.map(\.id))
            var merged = mapped(theirs)
            merged.sortOrder = mine.sortOrder; merged.isFallback = mine.isFallback
            merged.enabledGroupIDs.formUnion(mine.enabledGroupIDs.subtracting(known))
            let subscribed = Set(here.subscriptions.compactMap(\.listID))
            merged.enabledBlocklistIDs = merged.enabledBlocklistIDs.subtracting(subscribed).union(mine.enabledBlocklistIDs.intersection(subscribed))
            merged = followingGroups(merged, before: mine)
            guard isHere(theirs.machineID), merged != mine else { return nil }
            let needsLook = merged.loosensProtection || mine.switchingOnly != merged.switchingOnly || !merged.opensMore(than: mine).isEmpty
                || !mine.enabledBlocklistIDs.isSubset(of: merged.enabledBlocklistIDs)
            return .init(place: place, isNew: false, needsLook: needsLook, groups: merged.enabledGroupIDs, lists: merged.enabledBlocklistIDs)
        }
    }

    private func mapped(_ profile: Profile) -> Profile {
        let theirGroups = Dictionary(archive.groups.map { ($0.id, $0.name) }, uniquingKeysWith: { first, _ in first })
        var p = profile
        p.enabledGroupIDs = Set(profile.enabledGroupIDs.compactMap { id in here.groups.first { $0.id == id || $0.name == theirGroups[id] }?.id })
        p.enabledBlocklistIDs = profile.enabledBlocklistIDs.filter { here.listIDs.contains($0) }
        return p
    }

    private func followingGroups(_ profile: Profile, before: Profile?) -> Profile {
        var next = profile
        for subscription in here.subscriptions {
            guard let list = subscription.listID else { continue }
            let isOn = profile.enabledGroupIDs.contains(subscription.groupID)
            if !isOn { next.enabledBlocklistIDs.remove(list) } else if before?.enabledGroupIDs.contains(subscription.groupID) != true { next.enabledBlocklistIDs.insert(list) }
        }
        return next
    }

    private static func isSame(_ a: RuleCondition, _ b: RuleCondition) -> Bool {
        func withoutServer(_ condition: RuleCondition) -> RuleCondition {
            var condition = condition
            condition.server = .any
            guard case .app(var ref) = condition.app else { return condition }
            (ref.name, ref.letter, ref.tileHex) = ("", "", "")
            if ref.identifyBy == .signature, !ref.isSimulator { ref.path = nil }
            condition.app = .app(ref)
            return condition
        }
        return a.server == b.server && withoutServer(a) == withoutServer(b)
    }

    static func differences(theirs: [Rule], mine: [Rule], now: Date = Date(),
                                   deleted: [UUID: Date] = [:]) -> (added: [Rule], changed: [Rule]) {
        let byID = Dictionary(mine.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var added: [Rule] = [], changed: [Rule] = []
        for rule in theirs {
            if case .until(let end) = rule.lifetime, end <= now { continue }
            if let local = byID[rule.id] {
                if !saysTheSame(rule, local), lastChange(rule) > lastChange(local) { changed.append(rule) }
            } else if let deletedAt = deleted[rule.id], lastChange(rule) <= deletedAt {
                continue
            } else if !mine.contains(where: { $0.action == rule.action && $0.condition == rule.condition }) {
                added.append(rule)
            }
        }
        return (added, changed)
    }

    static func deletions(theirs: [RulesArchive.Tombstone], mine: [Rule]) -> [Rule] {
        let at = Dictionary(theirs.map { ($0.id, $0.at) }, uniquingKeysWith: { max($0, $1) })
        return mine.filter { rule in
            guard let deletedAt = at[rule.id], !BuiltInRules.isBuiltIn(ruleID: rule.id) else { return false }
            return lastChange(rule) <= deletedAt
        }
    }

    static func mayReplace(_ mine: Rule, with theirs: Rule, theirLists: [HostGroup], myLists: [HostGroup]) -> Bool {
        guard hasOwnList(mine) || hasOwnList(theirs) else { return true }
        guard mine.action == .allow || theirs.action != .allow else { return false }
        guard hasOwnList(mine), let held = myLists.first(where: { $0.id == mine.id }) else { return true }
        guard hasOwnList(theirs), let list = theirLists.first(where: { $0.id == mine.id }) else { return false }
        return mine.action != .deny || Set(list.entries).isSuperset(of: held.entries)
    }

    static func stricterLists(theirs: [Rule], mine: [Rule]) -> [Rule] {
        let allowed = Set(mine.lazy.filter { $0.action == .allow && hasOwnList($0) }.map(\.id))
        return theirs.filter { ($0.action == .deny || $0.action == .ask) && $0.isEnabled && hasOwnList($0) && allowed.contains($0.id) }
    }

    static func hasOwnList(_ rule: Rule) -> Bool { rule.condition.server == .group(rule.id) }

    static func extendedLists(theirRules: [Rule], theirs: [HostGroup], myRules: [Rule], mine: [HostGroup], action: RuleAction) -> [HostGroup] {
        let rules = Dictionary(myRules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let lists = Dictionary(mine.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let offered = Dictionary(theirs.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return theirRules.compactMap { rule in
            guard rule.action == action, rule.condition.server == .group(rule.id), let list = offered[rule.id], var held = lists[rule.id],
                  rules[rule.id]?.action == action else { return nil }
            let known = Set(held.entries)
            let added = list.entries.filter { entry in
                guard !known.contains(entry), let server = HostGroup.matchers(for: entry).first else { return false }
                var one = rule
                one.condition.server = server
                return !isDecidedOtherwise(one, by: myRules, lists: action == .allow ? mine : [])
            }
            guard !added.isEmpty else { return nil }
            held.entries = Array((held.entries + added).prefix(HostGroup.maxEntries))
            return held.entries.count > known.count ? held : nil
        }
    }

    static func isDecidedOtherwise(_ rule: Rule, by mine: [Rule], lists: [HostGroup]) -> Bool {
        mine.contains { other in
            other.isEnabled && other.action != rule.action && other.action != .pass
                && (isSame(other.condition, rule.condition) || RuleFolding.holds(rule.condition, other, in: lists))
        }
    }

    static func changed<T: Identifiable & Equatable>(theirs: [T], mine: [T]) -> [T] {
        let byID = Dictionary(mine.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return theirs.filter { item in byID[item.id].map { $0 != item } ?? false }
    }

    private static func lastChange(_ rule: Rule) -> Date { rule.modifiedAt ?? rule.createdAt }

    private static func saysTheSame(_ a: Rule, _ b: Rule) -> Bool {
        a.action == b.action && a.condition == b.condition && a.isEnabled == b.isEnabled && a.isPriority == b.isPriority
            && a.lifetime == b.lifetime && a.name == b.name && a.notes == b.notes && a.extras == b.extras && a.scheduleID == b.scheduleID && a.machineID == b.machineID && a.scheduledAction == b.scheduledAction
            && a.vpn == b.vpn && a.exitCountry == b.exitCountry && a.routeVia == b.routeVia && a.routeIfUnavailable == b.routeIfUnavailable
            && a.routeFallback == b.routeFallback && a.serviceClass == b.serviceClass && a.blocksUnlessAllowed == b.blocksUnlessAllowed && a.coversHelpers == b.coversHelpers && a.hasUnknownCondition == b.hasUnknownCondition
    }
}

extension Profile {
    var loosensProtection: Bool {
        mode == .silentAllow || trustsLocalNetwork == true || (dnsDomainResolvers?.isEmpty == false)
    }

    func opensMore(than other: Profile) -> [String] {
        let strictness: [OperatingMode] = [.silentAllow, .alert, .silentDeny]
        func rank(_ profile: Profile) -> Int { strictness.firstIndex(of: profile.mode) ?? 0 }
        func trust(_ profile: Profile) -> Int { profile.trustsLocalNetwork.map { $0 ? 2 : 0 } ?? 1 }
        var found: [String] = []
        if rank(self) < rank(other) { found.append(tr("\(mode.longTitle) instead of \(other.mode.longTitle)")) }
        if incomingDefault == .allow && other.incomingDefault == .deny { found.append(tr("incoming connections allowed")) }
        if trust(self) > trust(other) { found.append(tr("incoming connections from the local network")) }
        if !Set(dnsDomainResolvers ?? []).isSubset(of: other.dnsDomainResolvers ?? []) { found.append(tr("other domain resolvers")) }
        return found
    }

    var switchingOnly: Profile {
        var result = Profile(id: id, name: "", wifiNetworks: wifiNetworks, activatesOnEthernet: activatesOnEthernet, isFallback: isFallback,
                             autoSwitch: autoSwitch, sortOrder: sortOrder, machineID: machineID)
        (result.activatesOnHotspot, result.activatesWithoutVPN, result.activatesWithVPN) = (activatesOnHotspot, activatesWithoutVPN, activatesWithVPN)
        (result.scheduleID, result.isSchedulePaused, result.activatesAtDailyBytes) = (scheduleID, isSchedulePaused, activatesAtDailyBytes)
        return result
    }
}
