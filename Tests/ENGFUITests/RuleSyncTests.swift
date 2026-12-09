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
        first.updateSettings { $0.historyRetentionDays = 7; $0.shodanAPIKey = "secret" }
        await first.writeRuleSyncFiles()
        #expect(try String(contentsOf: try #require(FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).first)).contains("Travel") == false)
        first.updateSettings { $0.ruleSyncIncludesSettings = true }
        second.updateSettings { $0.ruleSyncIncludesSettings = true }
        await first.writeRuleSyncFiles()
        let text = try #require(FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
            .first { $0.lastPathComponent.contains(first.settings.ruleSyncID.prefix(8)) }.map { try String(contentsOf: $0) })
        #expect(text.contains("Travel") && !text.contains("secret"))
        let offer = try #require(await second.syncOffers().first)
        second.applySyncOffer(offer)
        #expect(second.profiles.contains { $0.name == "Travel" })
        #expect(second.settings.historyRetentionDays == 7)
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
        let group = HostGroup(name: "Office", entries: ["10.0.0.0/8"], machineID: "another-mac")
        m.hostGroups.append(group)
        let home = try #require(m.defaultGroup)
        let r = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: .group(group.id), port: .any,
                                            transport: .any, direction: .outgoing), groupID: home.id)))
        #expect(m.engineConfiguration.rules.first { $0.id == r.id }?.isEnabled == false)
        m.hostGroups[0].machineID = m.settings.ruleSyncID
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
}
