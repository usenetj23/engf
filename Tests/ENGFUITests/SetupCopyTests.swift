import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("The copy of the setup") struct SetupCopyTests {
    @MainActor private struct Place {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-test-\(UUID().uuidString)")
        var url: URL { dir.appendingPathComponent("engf.sqlite") }
        var backups: URL { dir.appendingPathComponent("Backups") }
        func block() throws { try Data().write(to: backups) }
        func unblock() throws { try FileManager.default.removeItem(at: backups) }
        func model() throws -> AppModel { AppModel(store: try Store(location: .file(url)), evaluator: RuleEngineEvaluator()) }
        func saved() async throws -> StoreSnapshot { try await Store(location: .file(url)).loadConfiguration() }
    }

    private static let title = "Some changes to your setup are not saved"

    private func blocked() async throws -> (Place, AppGroup, Rule) {
        let place = Place(), store = try Store(location: .file(place.url))
        let folder = RuleGroup(name: "Mine"), old = AppGroup(name: "Old")
        let rule = Rule(action: .deny, condition: RuleCondition(), groupID: folder.id)
        try await store.putAsSwift(groups: [folder])
        try await store.putAsSwift(rules: [rule])
        try await store.putAsSwift(profiles: [Profile(name: "Home", isFallback: true, enabledGroupIDs: [folder.id])])
        try SQLiteDatabase(path: place.url.path).run("INSERT INTO app_groups (id, json) VALUES (?, ?)", [.text(old.id.uuidString), .blob(JSONEncoder().encode(old))])
        try place.block()
        return (place, old, rule)
    }

    @Test func withoutTheCopyTheSetupIsReadShownAndTold() async throws {
        let (place, old, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        #expect(!model.storeUnreadable && !model.persistenceClosed)
        #expect(model.rules.contains { $0.id == rule.id } && model.appGroups == [old])
        #expect(model.lastError?.title == Self.title && model.unsavedSetupText != nil)
        model.lastError = nil

        let new = model.addAppGroup(name: "New")
        #expect(model.deleteAppGroup(old.id, deletingRules: true))
        _ = model.addGroup(name: "Later")
        await model.flushPersistence()
        #expect(model.lastError == nil && model.unsavedSetupText != nil && model.unsavedAppGroupIDs == [new.id, old.id])
        let saved = try await place.saved()
        #expect(saved.appGroups == [old] && saved.groups.contains { $0.name == "Later" })

        try place.unblock()
        let other = model.addAppGroup(name: "Other")
        for _ in 0..<2 { await withCheckedContinuation { model.persist(.barrier($0)) } }
        #expect(model.unsavedSetupText == nil && model.unsavedAppGroupIDs.isEmpty && model.lastError == nil)
        #expect(try await Set(place.saved().appGroups) == [new, other])
        #expect(FileManager.default.fileExists(atPath: place.backups.appendingPathComponent("before-0.6.0.sqlite").path))
        await model.stop()
    }

    @Test func aRuleWaitsForTheGroupItNames() async throws {
        let (place, old, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        let folder = rule.groupID, new = model.addAppGroup(name: "New")
        func named(_ group: UUID) -> Rule { Rule(action: .deny, condition: RuleCondition(app: .group(group)), groupID: folder) }
        let (waits, other, both) = (named(new.id), named(old.id), Rule(action: .deny, condition: RuleCondition(), groupID: folder))
        func put(_ changed: [Rule], in model: AppModel) {
            model.rules = model.rules.filter { rule in !changed.contains { $0.id == rule.id } } + changed
            model.saveRules(changed)
        }
        put([waits, other, both], in: model)
        let hours = Schedule(name: "Hours")
        model.changeSetup([.add(hours, LiveSetup.Uses(rules: 0))], by: .app)
        var timed = both
        timed.scheduleID = hours.id
        put([timed], in: model)
        await model.flushPersistence()
        timed.scheduleID = nil
        timed.condition.app = .group(new.id)
        put([timed], in: model)
        #expect(model.deleteSchedule(hours.id))
        await model.flushPersistence()
        #expect(model.unsavedRuleIDs == [waits.id, both.id])
        await model.stop()

        let again = try place.model()
        await again.load()
        #expect(!again.rules.contains { $0.id == waits.id } && again.rules.contains { $0.id == other.id })
        #expect(again.rules.first { $0.id == both.id }?.scheduleID == hours.id && again.schedules.map(\.id) == [hours.id])
        #expect(ConfigurationValidator.check(again.engineConfiguration).allSatisfy { !$0.holdsBack })
        let second = again.addAppGroup(name: "Second")
        put([named(second.id)], in: again)
        await again.flushPersistence()
        #expect(again.unsavedSetupText != nil)
        try place.unblock()
        again.housekeeping(Date())
        for _ in 0..<3 { await withCheckedContinuation { again.persist(.barrier($0)) } }
        #expect(again.unsavedSetupText == nil && again.unsavedRuleIDs.isEmpty && again.unsavedAppGroupIDs.isEmpty)
        let saved = try await place.saved()
        #expect(saved.appGroups.contains(second) && saved.rules.contains { $0.condition.app == .group(second.id) })
        await again.stop()
    }

    @Test func anUpdateOfARuleGroupIsSavedAsAWholeOrNotAtAll() async throws {
        let (place, _, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        let address = try #require(URL(string: "https://rules.example/x.json"))
        let list = Blocklist(name: "Moved", source: .remote(url: address), entries: [BlocklistEntry("a.example")!]), made = RuleGroup(name: "Made")
        let added = Rule(action: .deny, condition: RuleCondition(), groupID: made.id)
        model.groups.append(made)
        model.rules = model.rules.filter { $0.id != rule.id } + [added]
        model.blocklists.append(list)
        model.ruleSubscriptions = [RuleGroupSubscription(groupID: made.id, url: address, updatedAt: Date(timeIntervalSince1970: 1), listID: list.id)]
        var write = RuleGroupWrite()
        (write.groups, write.added, write.removed, write.list) = ([made], [added], [rule.id], list)
        write.settings = [StoreKey.ruleSubscriptions: try #require(model.ruleSubscriptionsText)]
        model.persist(.ruleGroup(write))
        model.persist(.rules([added]))
        await model.flushPersistence()
        #expect(model.unsavedGroupWrites.count == 1 && model.unsavedRuleIDs == [added.id] && model.unsavedSetupText != nil)
        let before = try await place.saved()
        #expect(before.rules.map(\.id) == [rule.id] && !before.groups.contains { $0.id == made.id } && !before.blocklists.contains { $0.id == list.id })
        model.persist(.setting(StoreKey.ruleSubscriptions, try #require(model.ruleSubscriptionsText)))
        await model.flushPersistence()
        #expect(try await model.store.setting(StoreKey.ruleSubscriptions) == "[]")

        try place.unblock()
        await model.flushPersistence()
        let saved = try await place.saved()
        #expect(saved.rules.map(\.id) == [added.id] && saved.groups.contains { $0.id == made.id })
        #expect(saved.blocklists.first { $0.id == list.id }?.entries == list.entries)
        #expect(try await model.store.setting(StoreKey.ruleSubscriptions)?.contains(list.id.uuidString) == true)
        #expect(model.unsavedGroupWrites.isEmpty && model.unsavedSetupText == nil)
        await model.stop()
    }

    @Test func housekeepingTriesAgain() async throws {
        let (place, old, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        let new = model.addAppGroup(name: "New")
        await withCheckedContinuation { model.persist(.barrier($0)) }
        try place.unblock()
        model.housekeeping(Date())
        for _ in 0..<2 { await withCheckedContinuation { model.persist(.barrier($0)) } }
        #expect(try await Set(place.saved().appGroups) == [old, new] && model.unsavedSetupText == nil)
        model.setupCopyProblem = nil
        await model.stop()
    }

    @Test func aScheduleStaysAsLongAsASavedGroupNamesIt() async throws {
        let (place, old, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let hours = Schedule(name: "Hours"), encoder = JSONEncoder()
        var timed = old
        timed.scheduleID = hours.id
        let raw = try SQLiteDatabase(path: place.url.path)
        try raw.run("UPDATE app_groups SET json = ?", [.blob(encoder.encode(timed))])
        try raw.run("INSERT INTO settings (key, value) VALUES ('schedules', ?)", [.text(String(decoding: encoder.encode([hours]), as: UTF8.self))])
        let model = try place.model()
        await model.load()
        #expect(model.schedules.map(\.id) == [hours.id])
        model.updateAppGroup(old)
        #expect(model.deleteSchedule(hours.id))
        await model.flushPersistence()
        let again = try place.model()
        await again.load()
        #expect(again.appGroups == [timed] && again.schedules.map(\.id) == [hours.id])
        #expect(ConfigurationValidator.check(again.engineConfiguration).allSatisfy { !$0.holdsBack })
        await again.stop()
        try place.unblock()
        await model.flushPersistence()
        #expect(try await model.store.setting(StoreKey.schedules) == "[]")
        #expect(try await place.saved().appGroups == [old])
        await model.stop()
    }

    @Test func aRuleWaitsUntilTheGroupItselfIsSaved() async throws {
        let (place, _, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let store = try Store(location: .file(place.url)), new = AppGroup(name: "New"), hours = Schedule(name: "Hours")
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(appGroups: [new]) }
        try place.unblock()
        var named = Rule(action: .deny, condition: RuleCondition(app: .group(new.id)), groupID: rule.groupID)
        named.scheduleID = hours.id
        await #expect { try await store.save(rules: [named]) } throws: { ($0 as? Store.SetupCopyMissing)?.rules == [named.id] }
        try await store.save(appGroups: [new])
        try await store.save(rules: [named])
        #expect(try await store.loadConfiguration().rules.contains { $0.id == named.id })
        try await store.setSetting(StoreKey.schedules, String(decoding: JSONEncoder().encode([hours]), as: UTF8.self))
        try await store.setSetting(StoreKey.schedules, "[]")
        #expect(try await store.setting(StoreKey.schedules) == "[]")
    }

    @Test func replacingAllRulesLeavesOutWhatNamesANewGroup() async throws {
        let (place, _, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        let new = AppGroup(name: "New"), folder = try #require(model.group(id: rule.groupID))
        var changed = rule
        changed.condition.app = .group(new.id)
        let plain = Rule(action: .deny, condition: RuleCondition(), groupID: folder.id)
        model.rules = [changed, plain]
        model.groups = [folder]
        model.put(appGroups: [new])
        model.persistRuleSet()
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.condition)) == [rule.condition, plain.condition])
        #expect(try await place.saved().rules.first { $0.id == rule.id }?.condition == rule.condition)
        try place.unblock()
        await model.flushPersistence()
        let saved = try await place.saved()
        #expect(saved.rules.first { $0.id == rule.id }?.condition.app == .group(new.id) && saved.appGroups.contains(new))
        await model.stop()
    }

    @Test func whatARuleStandsForStaysUntilItIsSaved() async throws {
        let (place, _, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        let new = model.addAppGroup(name: "New")
        let one = Rule(action: .deny, condition: RuleCondition(app: .group(new.id)), groupID: rule.groupID)
        model.rules = model.rules.filter { $0.id != rule.id } + [one]
        model.saveWithLists([one], deleting: [rule.id])
        for _ in 0..<2 { await model.flushPersistence() }
        #expect(try await place.saved().rules.contains { $0.id == rule.id })
        try place.unblock()
        for _ in 0..<2 { await model.flushPersistence() }
        let saved = try await place.saved().rules
        #expect(saved.contains { $0.id == one.id } && !saved.contains { $0.id == rule.id })
        await model.stop()
    }

    private func action(_ app: AppIdentity, _ place: Place) async throws -> RuleAction {
        let model = try place.model()
        await model.load()
        defer { Task { await model.stop() } }
        #expect(ConfigurationValidator.check(model.engineConfiguration).allSatisfy { !$0.holdsBack })
        return RuleEngine(model.engineConfiguration).evaluate(ConnectionRequest(app: app, host: "a.example", ip: nil, port: 443)).action
    }

    private static let app = AppIdentity(name: "App", bundleID: "com.example.app", path: "/Applications/App.app", signing: .developer("Example", team: "TEAM"))
    private static let other = AppIdentity(name: "Other", bundleID: "com.example.other", path: "/Applications/Other.app", signing: .developer("Example", team: "TEAM"))

    private func opened(with action: RuleAction) async throws -> (Place, AppModel, AppGroup, Rule) {
        let (place, _, rule) = try await blocked()
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        var saved = rule
        saved.action = action
        put([saved], in: model)
        await model.flushPersistence()
        let new = AppGroup(name: "New", members: [Self.app.ref()])
        model.changeSetup([.add(new, LiveSetup.Uses(rules: 0))], by: .app)
        return (place, model, new, saved)
    }

    private func put(_ changed: [Rule], in model: AppModel) {
        model.rules = model.rules.filter { rule in !changed.contains { $0.id == rule.id } } + changed
        model.saveRules(changed)
    }

    @Test(arguments: [true, false]) func anAllowThatWasTakenBackDoesNotReturn(isDeny: Bool) async throws {
        let (place, model, new, rule) = try await opened(with: .allow)
        defer { try? FileManager.default.removeItem(at: place.dir) }
        #expect(try await action(Self.app, place) == .allow)
        var changed = rule
        changed.condition.app = .group(new.id)
        if isDeny { changed.action = .deny } else { changed.isEnabled = false }
        put([changed], in: model)
        await model.flushPersistence()
        #expect(try await place.saved().rules.first { $0.id == rule.id }?.isEnabled == false)
        #expect(try await action(Self.app, place) != .allow)
        try place.unblock()
        await model.flushPersistence()
        let saved = try await place.saved().rules.first { $0.id == rule.id }
        #expect(saved?.condition == changed.condition && saved?.action == changed.action && saved?.isEnabled == isDeny)
        await model.stop()
    }

    @Test func anUpdateThatIsRefusedTakesItsPermissionsAllTheSame() async throws {
        let (place, _, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        var allow = rule
        allow.action = .allow
        let removed = Rule(action: .allow, condition: RuleCondition(), groupID: rule.groupID)
        put([allow, removed], in: model)
        await model.flushPersistence()
        #expect(try await action(Self.app, place) == .allow)
        var deny = allow
        deny.action = .deny
        var list = Blocklist(name: "Moved", source: .imported(path: "/made/up.txt"))
        list.entries = [BlocklistEntry("b.example")!]
        model.blocklists.append(list)
        model.rules = [deny]
        var write = RuleGroupWrite()
        (write.added, write.removed, write.list) = ([deny], [removed.id], list)
        model.persist(.ruleGroup(write))
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.id)) == [rule.id, removed.id])
        #expect(try await action(Self.app, place) != .allow)
        let later = Rule(action: .allow, condition: RuleCondition(), groupID: rule.groupID)
        put([later], in: model)
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.id)) == [rule.id, removed.id])
        try place.unblock()
        await model.flushPersistence()
        let saved = try await place.saved()
        #expect(Set(saved.rules.map(\.id)) == [rule.id, later.id] && saved.rules.first { $0.id == rule.id }?.action == .deny)
        #expect(saved.blocklists.contains { $0.id == list.id } && !model.hasUnsavedSetup)
        #expect(try await model.store.setting(StoreKey.unsavedSetup) == nil)
        await model.stop()
    }

    @Test func aListThatIsNotSavedIsNotedAndNoVersionIsKept() async throws {
        let (place, _, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        var list = Blocklist(name: "Mine", source: .imported(path: "/made/up.txt"))
        list.entries = [BlocklistEntry("a.example")!]
        model.blocklists.append(list)
        model.persist(.blocklist(list, withEntries: true))
        await model.flushPersistence()
        #expect(try await model.store.setting(StoreKey.unsavedSetup) != nil)
        await #expect(throws: ModelError.self) { try await model.backupData() }
        #expect(await model.saveVersion(sources: [.app], note: nil) == nil)
        let recorded = try #require(await model.saveVersion(sources: [.quit], note: nil, forRecord: true))
        #expect(try model.versionLibrary?.load(recorded.id).note?.contains("Not all changes were saved") == true)
        try place.unblock()
        await model.flushPersistence()
        #expect(try await model.store.setting(StoreKey.unsavedSetup) == nil)
        #expect(await model.saveVersion(sources: [.app], note: nil) != nil)
        await model.stop()
    }

    @Test func whatIsTriedAgainCountsAsNotSavedMeanwhile() async throws {
        let (place, _, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        let list = Blocklist(name: "Mine", source: .imported(path: "/made/up.txt"))
        model.blocklists.append(list)
        model.persist(.blocklist(list, withEntries: true))
        await model.flushPersistence()
        #expect(model.hasRefusedSetup)
        model.saveRefusedSetup()
        #expect(!model.hasRefusedSetup && model.hasUnsavedSetup)
        await #expect(throws: ModelError.self) { try await model.backupData() }
        try place.unblock()
        _ = try await model.backupData()
        #expect(!model.hasUnsavedSetup && model.refusedInFlight == 0)
        await model.stop()
    }

    @Test func aReplacedSetNeverAllowsMoreThanItShould() async throws {
        let (place, model, new, rule) = try await opened(with: .deny)
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let folder = RuleGroup(name: "Set")
        let all = Rule(action: .allow, condition: RuleCondition(), groupID: folder.id), deny = Rule(action: .deny, condition: RuleCondition(app: .group(new.id)), groupID: folder.id)
        model.savingRuleSet {
            (model.rules, model.groups) = ([all, deny], [folder])
            for id in model.profiles.map(\.id) { model.editProfile(id, by: .app) { $0.enabledGroupIDs = [folder.id] } }
        }
        await model.flushPersistence()
        #expect(model.isRuleSetUnsaved && model.hasUnsavedSetup)
        var counted = all
        counted.matchCount = 7
        put([counted], in: model)
        await model.flushPersistence()
        #expect(try await place.saved().rules.map(\.id) == [rule.id])
        #expect(try await action(Self.app, place) == .deny)

        try place.unblock()
        await model.flushPersistence()
        let saved = try await place.saved()
        #expect(Set(saved.rules.map(\.id)) == [all.id, deny.id] && saved.groups.map(\.id) == [folder.id])
        #expect(saved.profiles.map(\.enabledGroupIDs) == [[folder.id]] && !model.hasUnsavedSetup)
        #expect(try await action(Self.app, place) == .deny)
        #expect(try await action(Self.other, place) == .allow)
        await model.stop()
    }

    @Test func aReplacedSetBringsTheListOfARefusedUpdate() async throws {
        let (place, _, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        let address = try #require(URL(string: "https://rules.example/x.json"))
        let list = Blocklist(name: "Moved", source: .remote(url: address), entries: [BlocklistEntry("a.example")!]), made = RuleGroup(name: "Made")
        let deny = Rule(action: .deny, condition: RuleCondition(), groupID: made.id)
        model.groups.append(made)
        model.blocklists.append(list)
        model.ruleSubscriptions = [RuleGroupSubscription(groupID: made.id, url: address, updatedAt: Date(timeIntervalSince1970: 1), listID: list.id)]
        var write = RuleGroupWrite()
        (write.groups, write.list) = ([made], list)
        write.settings = [StoreKey.ruleSubscriptions: try #require(model.ruleSubscriptionsText)]
        model.persist(.ruleGroup(write))
        model.savingRuleSet { (model.rules, model.groups) = ([deny], [made]) }
        await model.flushPersistence()
        #expect(model.isRuleSetUnsaved && model.unsavedGroupWrites.count == 1)
        #expect(try await model.store.setting(StoreKey.ruleSubscriptions)?.contains(list.id.uuidString) != true)

        try place.unblock()
        await model.flushPersistence()
        let saved = try await place.saved()
        #expect(saved.rules.map(\.id) == [deny.id] && saved.groups.map(\.id) == [made.id])
        #expect(saved.blocklists.first { $0.id == list.id }?.entries == list.entries)
        #expect(try await model.store.setting(StoreKey.ruleSubscriptions)?.contains(list.id.uuidString) == true)
        #expect(!model.hasUnsavedSetup && model.unsavedSetupText == nil)
        await model.stop()
    }

    @Test func anAllowWaitsForTheBlockThatLimitsIt() async throws {
        let (place, model, new, rule) = try await opened(with: .deny)
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let deny = Rule(action: .deny, condition: RuleCondition(app: .group(new.id)), groupID: rule.groupID)
        let all = Rule(action: .allow, condition: RuleCondition(), groupID: rule.groupID), block = Rule(action: .deny, condition: RuleCondition(app: .app(Self.other.ref())), groupID: rule.groupID)
        var write = RuleGroupWrite()
        (write.added, write.removed) = ([deny, all, block], [rule.id])
        model.rules = [deny, all, block]
        model.persist(.ruleGroup(write))
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.id)) == [rule.id, block.id])
        let later = Rule(action: .allow, condition: RuleCondition(), groupID: rule.groupID)
        put([later], in: model)
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.id)) == [rule.id, block.id])
        #expect(try await action(Self.app, place) == .deny)
        model.rules.removeAll { $0.id == deny.id }
        model.persist(.deleteRules([deny.id]))
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.id)) == [all.id, block.id, later.id])
        try place.unblock()
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.id)) == [all.id, block.id, later.id] && !model.hasUnsavedSetup)
        await model.stop()
    }

    @Test func aGroupThatShrankAllowsNoMoreThanItShould() async throws {
        let (place, old, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        try place.unblock()
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        var group = old
        group.members = [Self.app.ref(), Self.other.ref()]
        model.updateAppGroup(group)
        let allow = Rule(action: .allow, condition: RuleCondition(app: .group(old.id)), groupID: rule.groupID)
        put([allow], in: model)
        await model.flushPersistence()
        #expect(try await action(Self.app, place) == .allow)
        let raw = try SQLiteDatabase(path: place.url.path)
        try raw.run("CREATE TRIGGER full BEFORE UPDATE ON app_groups BEGIN SELECT RAISE(ABORT, 'no'); END")
        group.members = [Self.other.ref()]
        model.updateAppGroup(group)
        await model.flushPersistence()
        #expect(try await action(Self.app, place) != .allow)
        #expect(model.unsavedRuleIDs == [allow.id] && model.unsavedAppGroupIDs == [old.id] && !model.isSetupCopyMissing)
        try raw.run("DROP TRIGGER full")
        await model.flushPersistence()
        #expect(try await action(Self.other, place) == .allow)
        #expect(try await place.saved().appGroups == [group] && !model.hasUnsavedSetup)
        await model.stop()
    }

    @Test(arguments: ["member", "tag", "schedule"]) func anAllowWaitsForAGroupThatBlocksMore(by change: String) async throws {
        let (place, old, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        try place.unblock()
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        let hours = Schedule(name: "Hours")
        model.changeSetup([.add(hours, LiveSetup.Uses(rules: 0))], by: .app)
        var group = old
        group.members = [Self.other.ref()] + (change == "member" ? [] : [Self.app.ref()])
        group.scheduleID = change == "schedule" ? hours.id : nil
        model.updateAppGroup(group)
        var deny = rule
        deny.condition.app = change == "tag" ? .tag("work") : .group(old.id)
        put([deny], in: model)
        await model.flushPersistence()
        let raw = try SQLiteDatabase(path: place.url.path)
        try raw.run("CREATE TRIGGER full BEFORE UPDATE ON app_groups BEGIN SELECT RAISE(ABORT, 'no'); END")
        (group.members, group.scheduleID, group.tags) = ([Self.other.ref(), Self.app.ref()], nil, change == "tag" ? ["work"] : [])
        model.updateAppGroup(group)
        let all = Rule(action: .allow, condition: RuleCondition(), groupID: rule.groupID), block = Rule(action: .deny, condition: RuleCondition(app: .app(Self.other.ref())), groupID: rule.groupID)
        put([all, block], in: model)
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.id)) == [deny.id, block.id])
        #expect(try await action(Self.app, place) != .allow)
        try raw.run("DROP TRIGGER full")
        await model.flushPersistence()
        #expect(try await Set(place.saved().rules.map(\.id)) == [deny.id, block.id, all.id] && !model.hasUnsavedSetup)
        #expect(try await action(Self.app, place) == .deny)
        await model.stop()
    }

    @Test func onlyWhatAWaitingAllowStandsForStays() async throws {
        let (place, _, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let store = try Store(location: .file(place.url)), folder = rule.groupID
        func allow(_ host: String) -> Rule { Rule(action: .allow, condition: RuleCondition(app: .app(Self.app.ref()), server: .host(host)), groupID: folder) }
        let (one, two, unrelated) = (allow("a.example"), allow("b.example"), Rule(action: .allow, condition: RuleCondition(app: .app(Self.other.ref())), groupID: folder))
        try await store.save(rules: [one, two, unrelated])
        let new = AppGroup(name: "New"), waits = Rule(action: .deny, condition: RuleCondition(app: .group(new.id)), groupID: folder)
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(appGroups: [new]) }
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(rules: [waits]) }
        var both = allow("a.example")
        both.condition.server = .any
        await #expect { try await store.save(rules: [both], deleting: [one.id, two.id, unrelated.id, rule.id], settings: [:]) } throws: { ($0 as? Store.SetupCopyMissing)?.removals == [one.id, two.id] }
        #expect(try await Set(place.saved().rules.map(\.id)) == [one.id, two.id])
    }

    @Test func aGroupThatCannotBeWrittenIsTriedAgain() async throws {
        let (place, old, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        try place.unblock()
        let model = try place.model()
        await model.load()
        model.settings.keepDailyBackups = false
        let raw = try SQLiteDatabase(path: place.url.path)
        try raw.run("CREATE TRIGGER full BEFORE INSERT ON app_groups BEGIN SELECT RAISE(ABORT, 'no'); END")
        let new = AppGroup(name: "New")
        model.changeSetup([.add(new, LiveSetup.Uses(rules: 0))], by: .app)
        put([Rule(action: .deny, condition: RuleCondition(app: .group(new.id)), groupID: rule.groupID)], in: model)
        await model.flushPersistence()
        #expect(try await place.saved().rules.map(\.id) == [rule.id])
        #expect(model.unsavedAppGroupIDs == [new.id] && model.unsavedSetupText?.contains("copy") == false && model.lastError?.title == Self.title)
        model.lastError = nil
        for _ in 0..<8 { await model.flushPersistence() }
        #expect(model.groupWriteFailures == AppModel.retryLimit + 1 && model.unsavedAppGroupIDs == [new.id] && model.lastError == nil)
        model.settings.keepDailyBackups = true
        model.keepDailyBackupIfDue(now: Date())
        await model.dailyBackupTask?.value
        #expect(try model.dailyBackupDay == nil && !FileManager.default.contentsOfDirectory(atPath: place.backups.path).contains { $0.hasSuffix(".json") })
        model.settings.keepDailyBackups = false
        try raw.run("DROP TRIGGER full")
        await model.flushPersistence()
        #expect(try await place.saved().appGroups == [old])
        model.housekeeping(Date())
        for _ in 0..<3 { await withCheckedContinuation { model.persist(.barrier($0)) } }
        #expect(try await Set(place.saved().appGroups) == [old, new])
        #expect(try await place.saved().rules.count == 2 && !model.hasUnsavedSetup && model.unsavedSetupText == nil && model.groupWriteFailures == 0)
        await model.stop()
    }

    @Test func aGroupStaysAsLongAsASavedRuleNamesIt() async throws {
        let (place, old, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let store = try Store(location: .file(place.url)), new = AppGroup(name: "New")
        var named = rule
        named.condition.app = .group(old.id)
        try await store.save(rules: [named])
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(appGroups: [new]) }
        var changed = named
        changed.condition.app = .group(new.id)
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(rules: [changed]) }
        try place.unblock()
        await #expect { try await store.deleteAppGroup(id: old.id) } throws: { ($0 as? Store.SetupCopyMissing)?.isWaiting == true }
        try await store.save(appGroups: [new])
        try await store.save(rules: [changed])
        try await store.deleteAppGroup(id: old.id)
        #expect(try await store.loadConfiguration().appGroups == [new])
    }

    @Test func noFileIsWrittenOfASetupThatIsNotSaved() async throws {
        let (place, model, _, _) = try await opened(with: .deny)
        defer { try? FileManager.default.removeItem(at: place.dir) }
        func refused(_ body: () async throws -> Void) async -> Bool {
            do { try await body(); return false } catch { return (error as? ModelError)?.title == Self.title }
        }
        #expect(await refused { _ = try await model.backupData() })
        #expect(await refused { _ = try await model.keyedBackupData(password: "made up password") })
        #expect(await refused { try await model.saveSnapshot(name: "Mine") })
        let before = model.rules
        await #expect(throws: (any Error).self) { try await model.importRulesAfterSnapshot(from: model.exportRulesJSON(), mode: .replace) }
        #expect(model.rules == before && model.snapshotLibrary?.list().isEmpty == true)
        try place.unblock()
        #expect(try await !model.backupData().isEmpty)
        await model.stop()
    }

    @Test func whatWasLostIsToldAtTheNextStart() async throws {
        let (place, model, _, _) = try await opened(with: .deny)
        defer { try? FileManager.default.removeItem(at: place.dir) }
        await model.stop()
        let title = "Not all changes were saved before eNGF quit"
        for _ in 0..<2 {
            let again = try place.model()
            await again.load()
            #expect(again.lastError?.title == Self.title)
            await again.stop()
        }
        let saved = try place.model()
        await saved.load()
        saved.settings.keepDailyBackups = false
        saved.updateAppGroup(try #require(saved.appGroups.first))
        await saved.flushPersistence()
        try place.unblock()
        await saved.flushPersistence()
        #expect(!saved.hasUnsavedSetup && saved.lastError?.title == Self.title)
        await saved.stop()
        for isFirst in [true, false] {
            let again = try place.model()
            await again.load()
            #expect((again.lastError?.title == title) == isFirst)
            await again.stop()
        }
    }

    @Test func whatWasLostIsToldAfterTheOtherDialog() async throws {
        let (place, model, _, _) = try await opened(with: .deny)
        defer { try? FileManager.default.removeItem(at: place.dir) }
        await model.stop()
        let again = try place.model()
        await again.load()
        again.settings.keepDailyBackups = false
        again.lastError = nil
        again.housekeeping(Date())
        #expect(again.lastError?.title == "Not all changes were saved before eNGF quit")
        again.lastError = nil
        again.housekeeping(Date())
        #expect(again.lastError == nil)
        await again.stop()
    }

    @Test func whatWasSavedAfterAllIsNotTold() async throws {
        let (place, model, _, _) = try await opened(with: .deny)
        defer { try? FileManager.default.removeItem(at: place.dir) }
        await model.flushPersistence()
        #expect(try await model.store.setting(StoreKey.unsavedSetup) != nil)
        try place.unblock()
        await model.stop()
        #expect(try await model.store.setting(StoreKey.unsavedSetup) == nil)
    }

    @Test func aRestoreWaitsForTheCopyOrGoesWithoutForGood() async throws {
        let (place, old, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let store = try Store(location: .file(place.url))
        var backup = try await store.backup()
        backup.appGroups = [AppGroup(name: "Restored")]
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.restore(backup) }
        #expect(try await store.loadConfiguration().appGroups == [old])
        try await store.restore(backup, withoutCopy: true)
        try place.unblock()
        try await store.copySetupBeforeWriting()
        try await store.save(appGroups: [old])
        #expect(!FileManager.default.fileExists(atPath: place.backups.appendingPathComponent("before-0.6.0.sqlite").path))
    }

    @Test func theOrderKeepsRulesThatStayAndAListGoesWithItsRule() async throws {
        let (place, _, rule) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let store = try Store(location: .file(place.url)), list = HostGroup(name: "Hosts"), encoder = JSONEncoder()
        func text(_ value: some Encodable) throws -> String { String(decoding: try encoder.encode(value), as: UTF8.self) }
        var named = rule
        named.condition.server = .group(list.id)
        let first = Rule(action: .deny, condition: RuleCondition(), groupID: rule.groupID)
        try await store.setSetting(StoreKey.hostGroups, text([list]))
        try await store.save(rules: [first, named], deleting: [], settings: [StoreKey.evaluationOrder: text([first.id, named.id])])
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(appGroups: [AppGroup(name: "New")]) }
        let waits = Rule(action: .deny, condition: RuleCondition(app: .group(UUID())), groupID: rule.groupID)
        await #expect(throws: Store.SetupCopyMissing.self) { try await store.save(rules: [waits], deleting: [first.id], settings: [StoreKey.evaluationOrder: text([waits.id, named.id])]) }
        #expect(try await store.setting(StoreKey.evaluationOrder) == text([first.id, waits.id, named.id]))
        try await store.save(rules: [rule], deleting: [], settings: [StoreKey.hostGroups: "[]"])
        #expect(try await store.setting(StoreKey.hostGroups) == "[]")
    }

    @Test func theCopyIsNotToldAsTheDatabase() {
        func told(_ code: Int32) -> String? { Store.SetupCopyMissing(reason: SQLiteError(code: code, message: "m", sql: "copy of the setup")).errorDescription }
        #expect(told(14) == "The copy of your setup could not be made or read (SQLite error 14)." && told(5)?.contains("database") == false)
        #expect(told(13)?.contains("disk is full") == true)
    }

    @Test func refusedListsAreSavedAsTheyAreNow() async throws {
        let (place, _, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        func list(_ name: String) -> Blocklist { Blocklist(name: name, source: .imported(path: "a.txt"), entries: [BlocklistEntry("\(name.lowercased()).example")!]) }
        let (first, gone) = (list("First"), list("Gone"))
        model.blocklists += [first, gone]
        model.persist(.blocklist(first, withEntries: true))
        model.persist(.blocklist(first, withEntries: false))
        model.persist(.blocklist(gone, withEntries: true))
        await withCheckedContinuation { model.persist(.barrier($0)) }
        #expect(model.unsavedLists[first.id]?.entries == true && model.unsavedSetupText != nil)
        model.blocklists.removeAll { $0.id == gone.id }
        try place.unblock()
        await model.flushPersistence()
        #expect(model.unsavedLists.isEmpty && model.unsavedSetupText == nil)
        let saved = try await place.saved().blocklists
        #expect(saved.first { $0.id == first.id }?.entries.map(\.value) == ["first.example"] && !saved.contains { $0.id == gone.id })
        await model.stop()
    }

    @Test func quittingTriesOnceMore() async throws {
        let (place, old, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        let model = try place.model()
        await model.load()
        var changed = old
        changed.name = "Changed"
        model.updateAppGroup(changed)
        await model.flushPersistence()
        #expect(try await place.saved().appGroups == [old])
        try place.unblock()
        await model.stop()
        #expect(try await place.saved().appGroups.map(\.name) == ["Changed"])
    }

    @Test func withTheCopyNothingIsSaid() async throws {
        let (place, _, _) = try await blocked()
        defer { try? FileManager.default.removeItem(at: place.dir) }
        try place.unblock()
        let model = try place.model()
        await model.load()
        #expect(model.lastError == nil && model.unsavedSetupText == nil && !model.toldSetupCopyProblem)
        await model.stop()
    }
}
