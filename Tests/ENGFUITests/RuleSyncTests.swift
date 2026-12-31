import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rule sync through a shared folder") struct RuleSyncTests {
    private let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sync-\(UUID().uuidString)")

    init() throws { try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true) }

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.addSyncFolder(folder)
        return m
    }

    private func rule(_ m: AppModel, _ action: RuleAction, _ domain: String) throws -> Rule {
        let group = try #require(m.defaultGroup)
        return try #require(m.addRule(Rule(action: action, condition: RuleCondition(app: .any, server: .domain(domain), port: .any,
                                           transport: .any, direction: .outgoing), createdAt: Date().addingTimeInterval(-100), groupID: group.id)))
    }

    @Test func eachMacWritesItsOwnFileAndSeesOnlyTheOthers() async throws {
        let first = try model(), second = try model()
        _ = try rule(first, .deny, "ads.example")
        await first.writeRuleSyncFiles()
        await second.writeRuleSyncFiles()
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).count == 2)
        #expect(await first.syncOffers().isEmpty)
        let offers = await second.syncOffers()
        #expect(offers.count == 1 && offers.first?.added.count == 1)
    }

    @Test func rulesOfWatchedApplicationsStayHere() async throws {
        let first = try model(), second = try model()
        var held = try rule(first, .deny, "held.example"), through = try rule(first, .allow, "let.example")
        (held.notes, through.notes) = (AppModel.holdNote, AppModel.watchNote)
        first.updateRule(held); first.updateRule(through)
        _ = try rule(first, .deny, "ads.example")
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        second.applySyncOffer(offer)
        #expect(second.rules.map(\.condition.server) == [.domain("ads.example")] && first.rules.count == 3)
    }

    @Test(arguments: [false, true]) func theGroupOfHeldApplicationsNeverSpoilsTheFile(holdsARuleOfTheUser: Bool) async throws {
        let first = try model(), second = try model()
        first.ensureGroupInEveryProfile(NewAppLedger.group)
        var held = try rule(first, .deny, "held.example")
        (held.groupID, held.notes) = (NewAppLedger.group.id, "a note of my own")
        first.updateRule(held)
        first.newApps.hold(T.slack, since: Date(), ruleID: held.id)
        var mine = try rule(first, .deny, "ads.example")
        if holdsARuleOfTheUser { mine.groupID = NewAppLedger.group.id; first.updateRule(mine) }
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        #expect(offer.added.map(\.id) == [mine.id])
    }

    @Test func nothingIsAppliedUntilAccepted() async throws {
        let first = try model(), second = try model()
        _ = try rule(first, .allow, "ads.example")
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        #expect(second.rules.isEmpty)
        second.applySyncOffer(offer)
        #expect(second.rules.map(\.condition.server) == [.domain("ads.example")])
        #expect(await second.syncOffers().isEmpty)
    }

    @Test func aChangedRuleIsOfferedAndReplacesTheLocalOne() async throws {
        let first = try model(), second = try model()
        var mine = try rule(first, .deny, "ads.example")
        await first.writeRuleSyncFiles()
        second.applySyncOffer(try #require(await second.syncOffers().first))
        mine.action = .allow
        first.updateRule(mine)
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        #expect(offer.added.isEmpty && offer.changed.count == 1)
        second.applySyncOffer(offer)
        #expect(second.rules.map(\.action) == [.allow])
    }

    @Test func aMacThatDoesNotKnowAutomaticBlocksDoesNotRemoveTheMark() async throws {
        let first = try model(), second = try model()
        var mine = try rule(first, .deny, "ads.example")
        await first.writeRuleSyncFiles()
        second.applySyncOffer(try #require(await second.syncOffers().first))
        var marked = try #require(second.rules.first)
        marked.isAutomaticBlock = true
        second.rules = [marked]
        mine.notes = "edited there"
        first.updateRule(mine)
        await first.writeRuleSyncFiles()
        second.applySyncOffer(try #require(await second.syncOffers().first))
        #expect(second.rules.first?.notes == "edited there" && second.rules.first?.goesFirst == true)
    }

    @Test func myNewerEditIsNotOfferedBack() async throws {
        let first = try model(), second = try model()
        var mine = try rule(first, .allow, "ads.example")
        await first.writeRuleSyncFiles()
        second.applySyncOffer(try #require(await second.syncOffers().first))
        await second.writeRuleSyncFiles()
        mine.action = .deny
        first.updateRule(mine)
        #expect(await first.syncOffers().isEmpty)
    }

    @Test func theSameRuleMadeOnBothMacsIsNotOfferedTwice() async throws {
        let first = try model(), second = try model()
        _ = try rule(first, .deny, "ads.example")
        _ = try rule(second, .deny, "ads.example")
        await first.writeRuleSyncFiles()
        #expect(await second.syncOffers().isEmpty)
    }

    @Test func lockedSettingsRefuseToApply() async throws {
        let first = try model(), second = try model()
        _ = try rule(first, .allow, "ads.example")
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        second.updateSettings { $0.settingsEditingProtected = true }
        second.lockSettings()
        second.applySyncOffer(offer)
        #expect(second.rules.isEmpty)
    }

    @Test func unreadableAndForeignFilesAreIgnored() async throws {
        let m = try model()
        try Data("{".utf8).write(to: folder.appendingPathComponent("Other (abcd1234).engfrules.json"))
        try Data("{}".utf8).write(to: folder.appendingPathComponent("notes.json"))
        #expect(await m.syncOffers().isEmpty)
    }

    @Test func matchStatisticsNeverReachTheFolder() async throws {
        let m = try model()
        var used = try rule(m, .deny, "ads.example")
        used.matchCount = 7
        used.lastMatchedAt = Date()
        m.updateRule(used)
        await m.writeRuleSyncFiles()
        let file = try #require(try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first)
        let written = try #require(try RulesArchive.decode(Data(contentsOf: file)).rules.first)
        #expect(written.matchCount == 0 && written.lastMatchedAt == nil)
    }

    @Test func oneUnreachableFolderDoesNotStopTheOthers() async throws {
        let m = try model()
        let missing = folder.appendingPathComponent("missing/folder").path
        m.updateSettings { $0.ruleSyncFolders.insert(missing, at: 0) }
        await m.writeRuleSyncFiles()
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).count == 1)
        #expect(m.ruleSyncProblem != nil)
    }

    @Test func keysNeverReachTheFolder() async throws {
        let m = try model()
        m.updateSettings { $0.threatIntelAPIKey = "sync-test-secret" }
        _ = try rule(m, .deny, "ads.example")
        await m.writeRuleSyncFiles()
        let file = try #require(try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first)
        #expect(!(try String(contentsOf: file, encoding: .utf8)).contains("sync-test-secret"))
    }

    @Test func versionsOfTheSameSeriesMatch() {
        #expect(RuleSync.isCompatible(theirs: "0.1.4", mine: "0.1.0"))
        #expect(!RuleSync.isCompatible(theirs: "0.2.0", mine: "0.1.0"))
        #expect(!RuleSync.isCompatible(theirs: nil, mine: "0.1.0"))
    }

    @Test func aFileFromAnotherSeriesIsReportedAndNotApplied() async throws {
        let first = try model(), second = try model()
        _ = try rule(first, .deny, "ads.example")
        await first.writeRuleSyncFiles()
        let file = try #require(try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
            .first { $0.lastPathComponent.contains(first.settings.ruleSyncID.prefix(8)) })
        var archive = try RulesArchive.decode(Data(contentsOf: file))
        archive.appVersion = "99.0.0"
        try archive.encoded().write(to: file)
        let offer = try #require(await second.syncOffers().first)
        #expect(offer.problem != nil)
        second.applySyncOffer(offer)
        #expect(second.rules.filter { $0.condition.server == .domain("ads.example") }.isEmpty)
    }

    @Test func profilesAndSettingsTravelOnlyWhenChosen() async throws {
        let first = try model(), second = try model()
        _ = first.addProfile(name: "Travel")
        first.updateSettings { $0.unusedRuleDays = 7; $0.shodanAPIKey = "shodan-key-1" }
        await first.writeRuleSyncFiles()
        #expect(try String(contentsOf: try #require(FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first), encoding: .utf8).contains("Travel") == false)
        first.updateSettings { $0.ruleSyncIncludesSettings = true }
        second.updateSettings { $0.ruleSyncIncludesSettings = true }
        await first.writeRuleSyncFiles()
        let text = try #require(FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
            .first { $0.lastPathComponent.contains(first.settings.ruleSyncID.prefix(8)) }.map { try String(contentsOf: $0, encoding: .utf8) })
        #expect(text.contains("Travel") && !text.contains("shodan-key-1"))
        let offer = try #require(await second.syncOffers().first)
        second.applySyncOffer(offer)
        #expect(second.profiles.contains { $0.name == "Travel" })
        #expect(second.settings.unusedRuleDays == 7)
    }

    @Test func aRuleForAnotherMacIsListedButNotEnforced() throws {
        let m = try model()
        let mine = try rule(m, .deny, "mine.example"), other = try rule(m, .deny, "other.example"), everyone = try rule(m, .deny, "all.example")
        var scoped = mine; scoped.machineID = m.settings.ruleSyncID; m.updateRule(scoped)
        var foreign = other; foreign.machineID = "another-mac"; m.updateRule(foreign)
        let enforced = Dictionary(uniqueKeysWithValues: m.engineConfiguration.rules.map { ($0.id, $0.isEnabled) })
        #expect(enforced[mine.id] == true && enforced[everyone.id] == true && enforced[other.id] == false)
        #expect(m.rules.count == 3)
    }

    @Test func aGroupForAnotherMacSwitchesOffItsRules() throws {
        let m = try model()
        let r = try rule(m, .deny, "grouped.example")
        var group = try #require(m.group(id: r.groupID))
        group.machineID = "another-mac"
        m.updateGroup(group)
        #expect(m.engineConfiguration.rules.first { $0.id == r.id }?.isEnabled == false)
    }

    @Test func everyInstallationHasAnIDFromTheStart() throws {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.ensureInstallationID()
        #expect(!m.settings.ruleSyncID.isEmpty)
        let id = m.settings.ruleSyncID
        m.ensureInstallationID()
        #expect(m.settings.ruleSyncID == id)
    }

    @Test func theScopeOfARuleSurvivesSyncAndOldFilesReadAsEveryMac() async throws {
        let first = try model(), second = try model()
        let r = try rule(first, .deny, "scoped.example")
        var scoped = r; scoped.machineID = first.settings.ruleSyncID; first.updateRule(scoped)
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        second.applySyncOffer(offer)
        let copy = try #require(second.rule(id: r.id))
        #expect(copy.machineID == first.settings.ruleSyncID)
        #expect(second.engineConfiguration.rules.first { $0.id == r.id }?.isEnabled == false)
        let old = try JSONEncoder().encode(Rule(action: .deny, condition: r.condition, groupID: r.groupID))
        #expect(try JSONDecoder().decode(Rule.self, from: old).machineID == nil)
    }

    @Test func aRuleNamingAnObjectOfAnotherMacIsSwitchedOff() throws {
        let m = try model()
        var group = HostGroup(name: "Office", entries: ["10.0.0.0/8"], machineID: "another-mac")
        m.put(hostGroups: [group])
        let home = try #require(m.defaultGroup)
        let r = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: .group(group.id), port: .any,
                                            transport: .any, direction: .outgoing), groupID: home.id)))
        #expect(m.engineConfiguration.rules.first { $0.id == r.id }?.isEnabled == false)
        group.machineID = m.settings.ruleSyncID
        m.put(hostGroups: [group])
        #expect(m.engineConfiguration.rules.first { $0.id == r.id }?.isEnabled == true)
    }

    @Test func aBlocklistForAnotherMacIsSwitchedOff() throws {
        let m = try model()
        let list = Blocklist(name: "Office list", source: .imported(path: "/tmp/list.txt"), machineID: "another-mac")
        m.blocklists.append(list)
        #expect(m.engineConfiguration.blocklists.first { $0.id == list.id }?.isEnabled == false)
        m.setBlocklistMachine(list.id, nil)
        #expect(m.engineConfiguration.blocklists.first { $0.id == list.id }?.isEnabled == true)
    }

    @Test func aProfileForAnotherMacIsNeverSwitchedTo() throws {
        let m = try model()
        let before = m.activeProfileID
        let other = Profile(name: "Office", enabledGroupIDs: [], machineID: "another-mac")
        m.profiles.append(other)
        m.switchProfile(other.id)
        #expect(m.activeProfileID == before)
        m.profiles[m.profiles.count - 1].machineID = m.settings.ruleSyncID
        m.switchProfile(other.id)
        #expect(m.activeProfileID == other.id)
    }


    @Test func aRuleDeletedHereIsNotOfferedBackAndOneDeletedThereIsOfferedForDeletion() async throws {
        let first = try model(), second = try model()
        let ads = try rule(first, .deny, "ads.example")
        await first.writeRuleSyncFiles()
        second.applySyncOffer(try #require(await second.syncOffers().first))
        #expect(second.rules.count == 1)
        _ = second.deleteRule(ads.id)
        #expect(await second.syncOffers().isEmpty)
        let third = try model()
        third.applySyncOffer(try #require(await third.syncOffers().first))
        #expect(third.rules.count == 1)
        _ = first.deleteRule(ads.id)
        await first.writeRuleSyncFiles()
        let offer = try #require(await third.syncOffers().first { $0.deletions.count == 1 })
        #expect(third.rules.count == 1)
        third.applySyncOffer(offer)
        #expect(third.rules.isEmpty)
    }

    @Test func aGroupWithNewContentsIsOfferedAndApplied() async throws {
        let first = try model(), second = try model()
        var group = first.addHostGroup(name: "Work", entries: ["a.example"])
        await first.writeRuleSyncFiles()
        second.put(hostGroups: [group])
        group.entries = ["a.example", "b.example"]
        first.updateHostGroup(group)
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        #expect(offer.changedHostGroups.map(\.entries) == [["a.example", "b.example"]])
        second.applySyncOffer(offer)
        #expect(second.hostGroups.first?.entries == ["a.example", "b.example"])
        #expect(await second.syncOffers().isEmpty)
    }

    @Test func aChangedProfileIsOfferedWhenProfilesAreShared() async throws {
        let first = try model(), second = try model()
        first.updateSettings { $0.ruleSyncIncludesSettings = true }
        second.updateSettings { $0.ruleSyncIncludesSettings = true }
        var shared = first.addProfile(name: "Office")
        second.profiles.append(shared)
        shared.mode = .silentDeny
        first.updateProfile(shared)
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first { !$0.changedProfiles.isEmpty })
        second.applySyncOffer(offer)
        #expect(second.profiles.first { $0.id == shared.id }?.mode == .silentDeny)
    }

    @Test func anOfferSetAsideStaysAwayUntilTheOtherMacChangesIt() async throws {
        let first = try model(), second = try model()
        _ = try rule(first, .deny, "ads.example")
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        second.dismissSyncOffer(offer)
        #expect(await second.syncOffers().isEmpty)
        _ = try rule(first, .deny, "more.example")
        await first.writeRuleSyncFiles()
        #expect(await second.syncOffers().first?.added.count == 2)
    }
}

@MainActor
@Suite("Sync tombstones and separate review parts") struct SyncReviewPartsTests {
    private let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sync-parts-\(UUID().uuidString)")

    private func model() throws -> AppModel {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.addSyncFolder(folder)
        return m
    }

    private func newRule(_ m: AppModel, _ domain: String) throws -> Rule {
        let group = try #require(m.defaultGroup)
        return try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .domain(domain)),
                                           createdAt: Date().addingTimeInterval(-100), groupID: group.id)))
    }

    @Test func deletingARuleAgainRefreshesItsTombstone() throws {
        let m = try model()
        var now = Date()
        m.clock = { now }
        let rule = try newRule(m, "ads.example")
        _ = m.deleteRule(rule.id)
        let first = try #require(m.syncTombstones.first { $0.id == rule.id }).at
        now = now.addingTimeInterval(3_600)
        m.rules.append(rule)
        _ = m.deleteRule(rule.id)
        let second = try #require(m.syncTombstones.first { $0.id == rule.id }).at
        #expect(second > first)
        #expect(m.syncTombstones.filter { $0.id == rule.id }.count == 1)
    }

    @Test func aRuleThatComesBackLosesItsTombstone() throws {
        let m = try model()
        let rule = try newRule(m, "ads.example")
        let archive = try RulesArchive.decode(m.exportRulesJSON())
        _ = m.deleteRule(rule.id)
        #expect(m.syncTombstones.contains { $0.id == rule.id })
        try m.importRules(from: archive.encoded(), mode: .merge)
        #expect(!m.syncTombstones.contains { $0.id == rule.id })
        _ = m.deleteRule(rule.id)
        try m.importRules(from: archive.encoded(), mode: .replace)
        #expect(!m.syncTombstones.contains { $0.id == rule.id })
    }

    @Test func theFileNeverNamesARulePresentHere() async throws {
        let m = try model()
        let rule = try newRule(m, "ads.example")
        _ = m.deleteRule(rule.id)
        m.rules.append(rule)
        await m.writeRuleSyncFiles()
        let written = try #require(try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first)
        let archive = try RulesArchive.decode(Data(contentsOf: written))
        #expect(archive.deletedRules?.contains { $0.id == rule.id } != true)
        #expect(!m.syncTombstones.contains { $0.id == rule.id })
    }

    @Test func applyingOnlyRulesKeepsTheLocalGroup() async throws {
        let first = try model(), second = try model()
        var group = first.addHostGroup(name: "Work", entries: ["a.example"])
        await first.writeRuleSyncFiles()
        second.put(hostGroups: [group])
        group.entries = ["other.example"]
        first.updateHostGroup(group)
        second.updateHostGroup({ var g = group; g.entries = ["mine.example"]; return g }())
        _ = try newRule(first, "ads.example")
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first)
        #expect(offer.changedHostGroups.count == 1)
        #expect(!offer.defaultSections.contains(.groups))
        second.applySyncOffer(offer, sections: offer.defaultSections)
        #expect(second.rules.count == 1)
        #expect(second.hostGroups.first?.entries == ["mine.example"])
        second.applySyncOffer(offer, sections: .groups)
        #expect(second.hostGroups.first?.entries == ["other.example"])
    }

    @Test func aProfileIsComparedOnlyOnGroupsTheOtherMacHas() async throws {
        let first = try model(), second = try model()
        first.updateSettings { $0.ruleSyncIncludesSettings = true }
        second.updateSettings { $0.ruleSyncIncludesSettings = true }
        let shared = first.addProfile(name: "Office")
        var mine = shared
        mine.enabledGroupIDs = Set(second.groups.filter { g in first.groups.contains { $0.name == g.name } }.map(\.id))
        mine.enabledBlocklistIDs = shared.enabledBlocklistIDs.filter { id in second.blocklists.contains { $0.id == id } }
        second.profiles.append(mine)
        await first.writeRuleSyncFiles()
        #expect(await second.syncOffers().allSatisfy { $0.changedProfiles.isEmpty })
        let local = second.addGroup(name: "Only here")
        mine.enabledGroupIDs.insert(local.id)
        second.updateProfile(mine)
        #expect(await second.syncOffers().allSatisfy { $0.changedProfiles.isEmpty })
        let both = try #require(first.groups.first)
        var theirs = try #require(first.profiles.first { $0.id == shared.id })
        theirs.enabledGroupIDs.remove(both.id)
        first.updateProfile(theirs)
        await first.writeRuleSyncFiles()
        let offer = try #require(await second.syncOffers().first { !$0.changedProfiles.isEmpty })
        #expect(offer.profileGroupChanges.first?.turnsOff == [both.name])
        second.applySyncOffer(offer)
        let applied = try #require(second.profiles.first { $0.id == shared.id })
        #expect(applied.enabledGroupIDs.contains(local.id))
    }
}

@MainActor
@Suite("Changes waiting from another Mac") struct SyncNoticeTests {
    private let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sync-notice-\(UUID().uuidString)")

    private func model() throws -> AppModel {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.addSyncFolder(folder)
        return m
    }

    @Test func theCountFollowsWhatWaitsAndSettingAsideClearsIt() async throws {
        let first = try model(), second = try model()
        let group = try #require(first.defaultGroup)
        _ = first.addRule(Rule(action: .deny, condition: RuleCondition(server: .domain("ads.example")), createdAt: Date().addingTimeInterval(-100), groupID: group.id))
        await first.writeRuleSyncFiles()
        await second.checkSyncOffers()
        #expect(second.syncOfferCount == 1)
        second.dismissSyncOffer(try #require(await second.syncOffers().first))
        await second.checkSyncOffers()
        #expect(second.syncOfferCount == 0)
    }

    @Test func eachNewContentIsAnnouncedOnce() async throws {
        let first = try model(), second = try model()
        let group = try #require(first.defaultGroup)
        _ = first.addRule(Rule(action: .deny, condition: RuleCondition(server: .domain("ads.example")), createdAt: Date().addingTimeInterval(-100), groupID: group.id))
        await first.writeRuleSyncFiles()
        await second.checkSyncOffers()
        #expect(second.announcedSyncOffers.count == 1)
        await second.checkSyncOffers()
        #expect(second.announcedSyncOffers.count == 1)
    }

    @Test func withoutFoldersNothingIsCounted() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.isLoaded = true
        await m.checkSyncOffers()
        #expect(m.syncOfferCount == 0)
    }
}
