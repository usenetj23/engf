import Foundation
import Testing
@testable import ENGFCore

@Suite("Configuration history") struct ConfigurationSnapshotTests {
    private func backup(rules: [Rule] = [], groups: [RuleGroup] = [], values: [String: String] = [:],
                        profiles: [Profile] = []) -> SettingsBackup {
        SettingsBackup(groups: groups, rules: rules, appGroups: [], profiles: profiles, blocklists: [], settings: AppSettings(),
                       values: values)
    }

    private func folder() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("engf-snapshots-\(UUID().uuidString)")
    }

    @Test func diffNamesAddedRemovedAndChangedRules() {
        let group = RuleGroup(name: "Mine")
        let kept = Rule(name: "Kept", action: .allow, condition: RuleCondition(), groupID: group.id)
        var changed = Rule(name: "Changed", action: .allow, condition: RuleCondition(), groupID: group.id)
        let removed = Rule(name: "Removed", action: .deny, condition: RuleCondition(), groupID: group.id)
        let added = Rule(name: "Added", action: .deny, condition: RuleCondition(), groupID: group.id)
        let old = backup(rules: [kept, changed, removed], groups: [group])
        changed.action = .deny
        var statsOnly = kept
        statsOnly.matchCount = 9
        let new = backup(rules: [statsOnly, changed, added], groups: [group])

        let diff = ConfigurationDiff.between(old, new)
        let rules = diff.sections.first { $0.title == "Rules" }?.changes
        #expect(rules?.map(\.name) == ["Added", "Changed", "Removed"])
        #expect(rules?.map(\.kind) == [.added, .changed, .removed])
        #expect(diff.sections.map(\.title) == ["Rules"])
    }

    @Test func diffCoversProfilesAndStoredGroups() throws {
        let host = HostGroup(name: "Mail servers", entries: ["example.com"])
        let json = String(decoding: try JSONEncoder().encode([host]), as: UTF8.self)
        let old = backup(profiles: [Profile(name: "Home")])
        let new = backup(values: [StoreKey.hostGroups: json])
        let diff = ConfigurationDiff.between(old, new)
        #expect(diff.sections.first { $0.title == "Host groups" }?.changes.map(\.name) == ["Mail servers"])
        #expect(diff.sections.first { $0.title == "Profiles" }?.changes.first?.kind == .removed)
        #expect(ConfigurationDiff.between(new, new).isEmpty)
    }

    @Test func savedSnapshotsListNewestFirstAndLoadBack() throws {
        let library = ConfigurationSnapshots(folder: folder())
        let group = RuleGroup(name: "Mine")
        let rule = Rule(name: "R", action: .deny, condition: RuleCondition(), groupID: group.id)
        let first = try library.save(name: " Before ", backup: backup(), now: Date(timeIntervalSince1970: 1_000))
        let second = try library.save(name: "After", backup: backup(rules: [rule], groups: [group]), now: Date(timeIntervalSince1970: 2_000))
        #expect(library.list().map(\.name) == ["After", "Before"])
        #expect(try library.load(second.id).backup.rules.map(\.id) == [rule.id])
        library.delete(first.id)
        #expect(library.list().count == 1)
    }

    @Test func theOldestSnapshotsBeyondTheLimitAreRemoved() throws {
        let library = ConfigurationSnapshots(folder: folder(), limit: 3)
        for n in 1...5 { try library.save(name: "S\(n)", backup: backup(), now: Date(timeIntervalSince1970: Double(n))) }
        #expect(library.list().map(\.name) == ["S5", "S4", "S3"])
    }
}
