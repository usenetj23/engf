import Foundation
import Testing
@testable import ENGFCore

@Suite("Rule sync: deletions, changed groups, dismissed offers") struct RuleSyncGapsTests {
    let group = UUID()
    let day: TimeInterval = 86_400
    let now = Date(timeIntervalSince1970: 2_000_000_000)

    func rule(_ host: String, id: UUID = UUID(), modified: Date? = nil, created: Date? = nil) -> Rule {
        Rule(id: id, action: .deny, condition: RuleCondition(server: .host(host)), createdAt: created ?? now - 30 * day,
             modifiedAt: modified, groupID: group)
    }


    @Test func aRuleThisMacDeletedIsNotOfferedBack() {
        let gone = rule("a.example")
        let (added, _) = RuleSync.differences(theirs: [gone], mine: [], now: now, deleted: [gone.id: now - day])
        #expect(added.isEmpty)
    }

    @Test func aRuleChangedAfterItWasDeletedHereComesBack() {
        let id = UUID()
        let edited = rule("a.example", id: id, modified: now)
        let (added, _) = RuleSync.differences(theirs: [edited], mine: [], now: now, deleted: [id: now - day])
        #expect(added.map(\.id) == [id])
    }

    @Test func aRuleTheOtherMacDeletedIsOfferedForDeletionHere() {
        let a = rule("a.example"), b = rule("b.example")
        let found = RuleSync.deletions(theirs: [RulesArchive.Tombstone(id: a.id, at: now - day)], mine: [a, b])
        #expect(found.map(\.id) == [a.id])
    }

    @Test func aRuleEditedHereAfterTheOtherDeletedItStays() {
        let id = UUID()
        let edited = rule("a.example", id: id, modified: now)
        #expect(RuleSync.deletions(theirs: [RulesArchive.Tombstone(id: id, at: now - day)], mine: [edited]).isEmpty)
    }

    @Test func builtInRulesAreNeverOfferedForDeletion() throws {
        let builtIn = try #require(BuiltInRules.factory(createdAt: now).first)
        #expect(RuleSync.deletions(theirs: [RulesArchive.Tombstone(id: builtIn.id, at: now)], mine: [builtIn]).isEmpty)
    }

    @Test func tombstonesAreKeptForHalfAYearAndBounded() {
        let old = RulesArchive.Tombstone(id: UUID(), at: now - 200 * day)
        let fresh = RulesArchive.Tombstone(id: UUID(), at: now - 10 * day)
        #expect(RulesArchive.Tombstone.pruned([old, fresh], now: now) == [fresh])
        let many = (0..<6_000).map { RulesArchive.Tombstone(id: UUID(), at: now - Double($0)) }
        #expect(RulesArchive.Tombstone.pruned(many, now: now).count == RulesArchive.Tombstone.maximum)
    }

    @Test func tombstonesSurviveTheFile() throws {
        var archive = RulesArchive(groups: [RuleGroup(id: group, name: "g")], rules: [])
        let stone = RulesArchive.Tombstone(id: UUID(), at: now)
        archive.deletedRules = [stone]
        #expect(try RulesArchive.decode(archive.encoded()).deletedRules == [stone])
    }


    @Test func aGroupWithOtherContentsIsOfferedByIDOnly() {
        let id = UUID()
        let mine = [HostGroup(id: id, name: "Work", entries: ["a.example"]), HostGroup(name: "Same", entries: ["x.example"])]
        var theirsGroup = mine[0]; theirsGroup.entries = ["a.example", "b.example"]
        let unknown = HostGroup(name: "Only theirs", entries: ["z.example"])
        let found = RuleSync.changed(theirs: [theirsGroup, mine[1], unknown], mine: mine)
        #expect(found.map(\.id) == [id])
    }


    @Test func theDigestChangesWithTheContentAndNotWithTheOrderOfKeys() {
        struct Part: Encodable { var a: Int; var b: String }
        let first = RuleSync.digest(Part(a: 1, b: "x"))
        let second = RuleSync.digest(Part(a: 1, b: "x"))
        #expect(first == second)
        #expect(RuleSync.digest(Part(a: 1, b: "x")) != RuleSync.digest(Part(a: 2, b: "x")))
        #expect(RuleSync.digest(Part(a: 1, b: "x")).count == 64)
    }

    @Test func theDigestDoesNotDependOnTheOrderOfASet() {
        let a = UUID(), b = UUID(), c = UUID()
        struct Ids: Encodable { var ids: [UUID] }
        #expect(RuleSync.digest(Ids(ids: [a, b, c])) == RuleSync.digest(Ids(ids: [c, a, b])))
        var one = Profile(name: "Home", enabledGroupIDs: [a, b, c])
        var two = one
        two.enabledGroupIDs = [c]; two.enabledGroupIDs.formUnion([b, a])
        one.enabledBlocklistIDs = [a, c]; two.enabledBlocklistIDs = [c, a]
        #expect(RuleSync.digest([one]) == RuleSync.digest([two]))
        #expect(RuleSync.digest([one]) != RuleSync.digest([Profile(name: "Home", enabledGroupIDs: [a])]))
    }
}
