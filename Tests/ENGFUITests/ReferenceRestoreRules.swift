@testable import ENGFCore
import Foundation
@testable import ENGFUI


struct ReferenceControlSetup {
    var objects: AppModel.ControlObjects
    var profile: Profile?
    var order: [UUID]?
}

extension AppModel {
    static func referenceHasSameOrder(_ here: ReferenceControlSetup, _ there: ReferenceControlSetup) -> Bool {
        guard let mine = here.order, let theirs = there.order else { return here.order == nil && there.order == nil }
        func ids(_ setup: ReferenceControlSetup) -> Set<UUID> { Set(setup.objects.rules.map(\.id)).union(setup.objects.blocklists.map(\.id)) }
        let both = ids(here).intersection(ids(there))
        let added = there.objects.rules.filter { !both.contains($0.id) }
        return added.allSatisfy(RuleTightening.onlyBlocks) && mine.filter(both.contains) == theirs.filter(both.contains)
    }

    func referenceChangedRules(_ here: ReferenceControlSetup, _ there: ReferenceControlSetup) throws -> RestoreDifference.Rules {
        let mine = Dictionary(here.objects.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let theirs = Dictionary(there.objects.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        func isSameUse(_ rule: Rule) -> Bool { ReferenceControlUse(rule, in: here.objects) == ReferenceControlUse(rule, in: there.objects) }
        let blocking = there.objects.rules.filter { mine[$0.id] == nil && RuleTightening.onlyBlocks($0) }
        let shown = try there.objects.rules.filter { rule in
            guard let old = mine[rule.id].map({ Self.sameDates($0, as: rule) }) else { return !RuleTightening.onlyBlocks(rule) }
            var saved = old
            saved.isManaged = rule.isManaged
            if try !ReferenceFields.fields(saved, rule, "rule").isEmpty { return true }
            return !RuleTightening.onlyBlocks(rule) && isHere(rule.machineID) && (!isSameUse(rule) || Self.opens(inForce(old, here), inForce(rule, there)))
        }
        let lost = here.objects.rules.filter { rule in
            guard rule.isEnabled, isHere(rule.machineID), Self.controlHoldsBack(rule) else { return false }
            guard let new = theirs[rule.id].map({ Self.sameDates($0, as: rule) }), new.isEnabled, isSameUse(rule), !RuleTightening.mayLoosen(rule, to: new) else { return true }
            let now = inForce(rule, here), then = inForce(new, there)
            return now.isEnabled && (!then.isEnabled || RuleTightening.mayLoosen(now, to: then))
        }
        let gone = here.objects.rules.count { rule in theirs[rule.id] == nil && !lost.contains { $0.id == rule.id } }
        func places(_ rules: [Rule], in all: [Rule]) -> [Int] { rules.compactMap { rule in all.firstIndex { $0.id == rule.id } } }
        return .init(shown: places(shown, in: there.objects.rules), lost: places(lost, in: here.objects.rules), blocking: blocking.count, gone: gone)
    }

    private static func opens(_ old: Rule, _ new: Rule) -> Bool {
        var new = new
        if old.isEnabled { new.isEnabled = true }
        return RuleTightening.mayLoosen(old, to: new)
    }

    private func inForce(_ rule: Rule, _ setup: ReferenceControlSetup) -> Rule {
        let group = setup.objects.groups.first { $0.id == rule.groupID }, section = setup.objects.sections.holder(for: rule)
        var result = rule
        result.isEnabled = rule.isEnabled && isHere(rule.machineID) && group?.isEnabled == true && isHere(group?.machineID)
            && section?.isActive != false && setup.profile?.enabledGroupIDs.contains(rule.groupID) != false
        return result
    }

    private static func sameDates(_ rule: Rule, as other: Rule) -> Rule {
        var result = rule
        if abs(rule.createdAt.timeIntervalSince(other.createdAt)) < 1 { result.createdAt = other.createdAt }
        if case .until(let end) = rule.lifetime, case .until(let otherEnd) = other.lifetime, abs(end.timeIntervalSince(otherEnd)) < 1 { result.lifetime = other.lifetime }
        return result
    }

}

@MainActor private struct ReferenceControlUse: Equatable {
    private let apps: [AppGroup], hosts: [HostGroup], ports: [PortGroup], schedules: [Schedule], section: UUID?

    init(_ rule: Rule, in setup: AppModel.ControlObjects) {
        func plain<Object>(_ list: [Object], _ name: WritableKeyPath<Object, String>) -> [Object] {
            list.map { var copy = $0; copy[keyPath: name] = ""; return copy }
        }
        let apps = setup.appGroups.filter { group in
            switch rule.condition.app {
            case .group(let id): id == group.id
            case .tag(let tag): group.tags.contains(tag)
            default: false
            }
        }
        hosts = plain(setup.hostGroups.filter { rule.condition.server == .group($0.id) }, \.name)
        ports = plain(setup.portGroups.filter { rule.condition.port == .group($0.id) }, \.name)
        section = setup.sections.holder(for: rule)?.scheduleID
        let used = Set([rule.scheduleID, section].compactMap(\.self) + apps.compactMap(\.scheduleID))
        schedules = plain(setup.schedules.filter { used.contains($0.id) }.sorted { $0.id.uuidString < $1.id.uuidString }, \.name)
        self.apps = plain(apps, \.name).map { var copy = $0; copy.category = ""; return copy }.sorted { $0.id.uuidString < $1.id.uuidString }
    }
}

@MainActor enum ReferenceFields {
    static let harmless: [String: Set<String>] = [
        "rule": [
            "notes",
            "lastMatchedAt", "matchCount",
            "modifiedAt",
            "sortOrder",
            "sectionScheduleID",
        ],
        "group": ["color"],
        "section": ["color", "isCollapsed"],
        "object": ["category"],
        "profile": ["symbolName"],
        "blocklist": [
            "summary",
            "blockedToday", "lastError", "heldUpdateCount", "skippedLines",
            "updatedAt",
            "checkedAt", "etag", "lastModified",
        ],
        "settings": [
            "appNotes",
            "menuBarItem", "menuBarSections", "menuBarWidgets",
            "hasCompletedOnboarding",
        ],
    ]

    static func fields<Model: Codable & Equatable>(_ old: Model, _ new: Model, _ kind: String) throws -> [String] {
        guard old != new else { return [] }
        let before = try ControlRestoreReview.object(old), after = try ControlRestoreReview.object(new)
        let found: Set<String> = Set(before.keys).union(after.keys).subtracting(harmless[kind] ?? []).filter { key in
            guard !ControlRestoreReview.isSame(before[key], after[key]) else { return false }
            var mixed = before
            mixed[key] = after[key]
            return ControlRestoreReview.model(Model.self, mixed) != old
        }
        var rest = after
        for key in found.union(harmless[kind] ?? []) { rest[key] = before[key] }
        guard let rest = ControlRestoreReview.model(Model.self, rest), rest == ControlRestoreReview.model(Model.self, before) else { throw ControlRestoreReview.CannotName() }
        return found.sorted()
    }
}
