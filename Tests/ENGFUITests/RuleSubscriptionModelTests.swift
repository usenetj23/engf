import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Subscribed rule groups in the model")
struct RuleSubscriptionModelTests {
    private final class Feed: @unchecked Sendable {
        private let lock = NSLock()
        private var answer: Result<String, Error> = .failure(URLError(.notConnectedToInternet))
        private var asked: [BlocklistDownload.Validators?] = []
        func set(_ next: Result<String, Error>) { lock.withLock { answer = next } }
        var requests: [BlocklistDownload.Validators?] { lock.withLock { asked } }
        func fetch(_ validators: BlocklistDownload.Validators?) throws -> (RuleGroupContent, BlocklistDownload.Validators) {
            let text = try lock.withLock { asked.append(validators); return try answer.get() }
            return (try BlocklistDownload.readRuleGroup(Data(text.utf8)), .init(etag: "\"\(text.hashValue)\""))
        }
    }

    private let feed = Feed()
    private let url = URL(string: "https://rules.example/a.lsrules")!

    private func model(_ store: Store? = nil) throws -> AppModel {
        let m = AppModel(store: try store ?? Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.fetchRuleGroup = { [feed] _, validators in try feed.fetch(validators) }
        return m
    }

    private func file(_ domains: [String], hosts: [String] = []) -> String {
        let rules = domains.map { #"{"action":"deny","process":"/usr/bin/curl","remote-domains":"\#($0)"}"# }
            + [#"{"action":"allow","process":"any","remote":"any","priority":true}"#]
        let listed = hosts.map { "\"\($0)\"" }.joined(separator: ",")
        return #"{"name":"Feed","rules":[\#(rules.joined(separator: ","))],"denied-remote-hosts":[\#(listed)]}"#
    }

    private func subscribe(_ m: AppModel, _ text: String) async throws -> UUID {
        feed.set(.success(text))
        return try #require(await m.takeRuleGroup(try await m.previewRuleGroup(url: url)))
    }

    private func servers(_ m: AppModel, _ group: UUID) -> Set<ServerMatcher> { Set(m.rules.filter { $0.groupID == group }.map(\.condition.server)) }

    private let ten = (0..<10).map { "d\($0).example" }

    @Test func thePreviewChangesNothingAndSubscribingTakesOnlyBlocks() async throws {
        let m = try model()
        feed.set(.success(file(["a.example"], hosts: ["bad.example"])))
        let rules = m.rules, groups = m.groups
        let preview = try await m.previewRuleGroup(url: url)
        #expect(m.rules == rules && m.groups == groups && m.ruleSubscriptions.isEmpty)
        #expect(preview.added.count == 1 && preview.entries.count == 1 && preview.content.notTaken.allow == 1)

        let id = try #require(await m.takeRuleGroup(preview))
        #expect(m.group(id: id)?.name == "Feed" && m.activeProfile?.enabledGroupIDs.contains(id) == true)
        #expect(m.rules.filter { $0.groupID == id }.allSatisfy { $0.action == .deny })
        let list = try #require(m.blocklists.first { $0.remoteURL == url })
        #expect(list.entries.map(\.value) == ["bad.example"] && m.activeProfile?.enabledBlocklistIDs.contains(list.id) == true)
        await #expect(throws: (any Error).self) { try await m.previewRuleGroup(url: url) }
    }

    @Test func aRefusedImportChangesNothing() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"]))
        let archive = try RulesArchive(groups: [RuleGroup(name: "Theirs")], rules: [Rule(action: .deny, condition: RuleCondition(server: .host("x.example")), groupID: UUID())]).encoded()
        let rules = Data(#"{"name":"File","rules":[{"action":"deny","process":"any","remote":"list","remote-hosts":["y.example"]}]}"#.utf8)
        let preview = try await m.previewRuleGroup(url: url, updating: id)
        let before = (m.rules, m.groups, m.blocklists.map(\.id), m.ruleSubscriptions, m.profiles)
        m.isSetupLost = true
        #expect(throws: (any Error).self) { try m.importRules(from: archive) }
        #expect(throws: (any Error).self) { try m.importRuleFile(from: rules) }
        #expect(await m.takeRuleGroup(preview) == nil)
        #expect(m.pasteRules([Rule(action: .deny, condition: RuleCondition(server: .host("z.example")), groupID: UUID())], anchor: nil).isEmpty)
        #expect(m.rules == before.0 && m.groups == before.1 && m.blocklists.map(\.id) == before.2 && m.ruleSubscriptions == before.3 && m.profiles == before.4)
    }

    @Test func theSameFileAgainIsTakenWhenThereIsNoRoomLeft() throws {
        let m = try model()
        let rules = Data(#"{"name":"File","rules":[{"action":"deny","process":"any","remote-domains":["y.example"]}]}"#.utf8)
        #expect(try m.importRuleFile(from: rules).addedRules == 1)
        let group = m.groups[0].id
        m.rules += (0..<FilterLimits.rules - m.rules.count).map { Rule(action: .deny, condition: RuleCondition(port: .single(UInt16($0 % 60_000 + 1))), groupID: group) }
        #expect(m.rules.count == FilterLimits.rules)
        #expect(try m.importRuleFile(from: rules).addedRules == 0)
        #expect(throws: (any Error).self) { try m.importRuleFile(from: Data(#"{"name":"File","rules":[{"action":"deny","process":"any","remote-domains":["z.example"]}]}"#.utf8)) }
    }

    @Test func anUpdateLeavesTheUsersRulesAndChoicesAlone() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example", "b.example"]))
        let own = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("mine.example")), groupID: id)))
        var off = try #require(m.rules.first { $0.condition.server == .domain("b.example") })
        off.isEnabled = false
        #expect(m.updateRule(off))
        feed.set(.success(file(["b.example", "c.example"], hosts: ["late.example"])))
        await m.refreshRuleGroup(id)
        #expect(servers(m, id) == [.host("mine.example"), .domain("b.example"), .domain("c.example")])
        #expect(m.rule(id: own.id) == own && m.rule(id: off.id)?.isEnabled == false)
        #expect(m.blocklists.first { $0.remoteURL == url }?.entries.map(\.value) == ["late.example"])
        #expect(m.undoRuleTitle == nil)
    }

    @Test func aFailedEmptyOrShrunkenDownloadKeepsWhatIsThere() async throws {
        let m = try model()
        let id = try await subscribe(m, file(ten, hosts: ["bad.example"]))
        let rules = m.rules
        let answers: [Result<String, Error>] = [.failure(URLError(.timedOut)), .success(""), .success("<html>moved</html>"),
                                                .success(#"{"rules":[]}"#), .success(file([])), .success(file(["d0.example"]))]
        for answer in answers {
            feed.set(answer)
            await m.refreshRuleGroup(id)
            #expect(m.rules == rules && m.blocklists.first { $0.remoteURL == url }?.entries.count == 1)
            #expect(m.ruleSubscriptionCheck(m.ruleSubscriptions[0])?.problem != nil)
        }
        #expect(m.ruleSubscriptionCheck(m.ruleSubscriptions[0])?.isWaiting == true)
        let preview = try await m.previewRuleGroup(url: url, updating: id)
        #expect(preview.isShrunken && preview.removed == 9)
        #expect(await m.takeRuleGroup(preview) == id)
        #expect(servers(m, id) == [.domain("d0.example")])
        #expect(m.ruleSubscriptionCheck(m.ruleSubscriptions[0])?.problem == nil)
    }

    @Test func anUnchangedAnswerOnlyRecordsTheCheck() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"]))
        let version = m.ruleSubscriptions[0].updatedAt
        feed.set(.failure(BlocklistDownload.Failure.notModified))
        await m.refreshRuleGroup(id)
        #expect(m.ruleSubscriptions[0].updatedAt == version && m.ruleSubscriptionCheck(m.ruleSubscriptions[0])?.problem == nil)
        #expect(feed.requests.last??.isEmpty == false)
        m.ruleSubscriptions[0].updatedAt = version.addingTimeInterval(-60)
        await m.refreshRuleGroup(id)
        #expect(feed.requests.last == .some(nil))
    }

    @Test func reviewedUpdatesWaitForTheUser() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"]))
        m.updateSettings(by: .user) { $0.reviewBlocklistUpdates = true }
        feed.set(.success(file(["a.example", "b.example"])))
        await m.refreshRuleGroup(id)
        #expect(servers(m, id) == [.domain("a.example")] && m.ruleSubscriptionCheck(m.ruleSubscriptions[0])?.isWaiting == true)
    }

    @Test func aLockedAppTakesMoreBlocksButGivesNoneBack() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example", "b.example"], hosts: ["x.example"]))
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        for smaller in [file(["a.example"], hosts: ["x.example"]), file(["a.example", "b.example"], hosts: ["y.example", "z.example"])] {
            feed.set(.success(smaller))
            #expect(await m.takeRuleGroup(try await m.previewRuleGroup(url: url, updating: id)) == nil)
            #expect(m.lastError?.title == "Settings are locked")
        }
        #expect(!m.deleteGroup(id) && m.ruleSubscriptions.count == 1)
        feed.set(.success(file(["a.example", "b.example", "c.example"], hosts: ["x.example"])))
        #expect(await m.takeRuleGroup(try await m.previewRuleGroup(url: url, updating: id)) == id)
        #expect(servers(m, id).count == 3)
    }

    @Test func deletingTheGroupEndsTheSubscriptionWithoutTellingOtherMacs() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        #expect(m.deleteGroup(id))
        #expect(m.ruleSubscriptions.isEmpty && m.ruleSubscriptionChecks.isEmpty)
        #expect(!m.blocklists.contains { $0.remoteURL == url })
        #expect(m.syncTombstones.isEmpty)
    }

    @Test func theRulesOfASubscriptionStayOutOfTheSyncFile() async throws {
        let m = try model()
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("rule-subscription-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        m.addSyncFolder(folder)
        let id = try await subscribe(m, file(["a.example"]))
        func written() async throws -> RulesArchive {
            await m.writeRuleSyncFiles()
            let name = try #require(try FileManager.default.contentsOfDirectory(atPath: folder.path).first { !$0.hasPrefix(".") })
            return try RulesArchive.decode(Data(contentsOf: folder.appendingPathComponent(name)))
        }
        var archive = try await written()
        #expect(!archive.groups.contains { $0.id == id } && !archive.rules.contains { $0.groupID == id })
        let own = try #require(m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("mine.example")), groupID: id)))
        archive = try await written()
        #expect(archive.rules.filter { $0.groupID == id }.map(\.id) == [own.id] && archive.groups.contains { $0.id == id })
    }

    @Test func theSubscriptionComesBackAfterARestartAndFromABackup() async throws {
        let store = try Store(location: .memory)
        let m = try model(store)
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        await m.flushPersistence()
        let backup = try await store.backup()
        let before = ConfigurationFingerprint.of(backup)
        feed.set(.failure(URLError(.timedOut)))
        await m.refreshRuleGroup(id)
        await m.flushPersistence()
        #expect(ConfigurationFingerprint.of(try await store.backup()) == before)

        let other = try Store(location: .memory)
        try await other.restore(backup)
        let raw = try #require(try await other.setting(StoreKey.ruleSubscriptions))
        let saved = try JSONDecoder().decode([RuleGroupSubscription].self, from: Data(raw.utf8))
        let restored = try model(other)
        restored.groups = backup.groups
        var foreign = saved[0]
        foreign.groupID = UUID()
        var plain = saved[0]
        plain.url = try #require(URL(string: "http://rules.example/a.lsrules"))
        restored.restoreRuleSubscriptions([plain, foreign] + saved, checks: [:])
        #expect(restored.ruleSubscriptions == m.ruleSubscriptions)
    }

    @Test func updatesFollowTheScheduleAndTheListsOwnUpdateButton() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        let count = feed.requests.count
        m.refreshDueBlocklists(now: Date())
        for _ in 0..<20 { await Task.yield() }
        #expect(feed.requests.count == count)
        feed.set(.success(file(["a.example"], hosts: ["bad.example", "more.example"])))
        await m.refreshBlocklist(try #require(m.blocklists.first { $0.remoteURL == url }).id)
        #expect(m.blocklists.first { $0.remoteURL == url }?.entries.count == 2)
        m.refreshDueBlocklists(now: Date() + 8 * 86_400)
        for _ in 0..<100 where feed.requests.count < count + 2 { try await Task.sleep(for: .milliseconds(20)) }
        #expect(feed.requests.count == count + 2)
        #expect(m.managementPolicy.blocklistURLs.isEmpty && m.ruleSubscription(ofGroup: id) != nil)
    }

    @Test func changesAreInTheAuditLog() async throws {
        let m = try model()
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).log")
        defer { try? FileManager.default.removeItem(at: file) }
        m.auditLog = AuditLog(url: file)
        let id = try await subscribe(m, self.file(["a.example", "b.example"]))
        feed.set(.success(self.file(["b.example"])))
        await m.refreshRuleGroup(id)
        #expect(m.deleteGroup(id))
        m.auditLog?.flush()
        let text = try String(contentsOf: file, encoding: .utf8)
        #expect(text.contains("rule group subscribed") && text.contains("rule group unsubscribed"))
        #expect(text.contains("rule group updated") && text.contains("no longer blocked") && text.contains("a.example"))
    }

    private func list(_ m: AppModel) throws -> Blocklist { try #require(m.blocklists.first { $0.remoteURL == url }) }

    private func blocks(_ m: AppModel, _ host: String) -> Bool {
        let request = ConnectionRequest(app: T.slack, host: host, ip: nil, port: 443)
        return RuleEngine(m.engineConfiguration).evaluate(request, now: Date()).action == .deny
    }

    @Test func theListBlocksOnlyWhereItsGroupApplies() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        #expect(blocks(m, "bad.example"))
        m.setGroupEnabled(id, false)
        #expect(!blocks(m, "bad.example"))
        m.setGroupEnabled(id, true)

        var group = try #require(m.group(id: id))
        group.machineID = "another-mac"
        #expect(m.updateGroup(group) && !blocks(m, "bad.example"))
        group.machineID = nil
        #expect(m.updateGroup(group))

        let separator = m.addSeparator(name: "S", color: .blue)
        m.assignGroups([id], toSeparator: separator.id)
        m.setSeparator(separator.id, active: false)
        #expect(!blocks(m, "bad.example"))
        m.setSeparator(separator.id, active: true)
        #expect(blocks(m, "bad.example"))
        m.put(schedules: [Schedule(name: "Nights")])
        let schedule = m.schedules[0].id
        m.setSchedule(schedule, ofSeparator: separator.id)
        #expect(try m.listSchedules[list(m).id] == schedule)
    }

    @Test func theListFollowsItsGroupInEachProfile() async throws {
        let m = try model()
        let active = try #require(m.activeProfile)
        let id = try await subscribe(m, file(["a.example"]))
        let other = m.addProfile(name: "Other")
        m.setGroup(id, enabled: true, in: other.id)
        m.setGroup(id, enabled: false, in: active.id)
        feed.set(.success(file(["a.example"], hosts: ["bad.example"])))
        await m.refreshRuleGroup(id)
        let list = try list(m).id
        func lists(_ profile: UUID) -> Bool { m.profiles.first { $0.id == profile }?.enabledBlocklistIDs.contains(list) == true }
        #expect(!lists(active.id) && lists(other.id) && !blocks(m, "bad.example"))
        m.setGroup(id, enabled: true, in: active.id)
        #expect(lists(active.id) && blocks(m, "bad.example"))
        m.setBlocklist(list, enabled: false, in: active.id)
        feed.set(.success(file(["a.example"], hosts: ["bad.example", "more.example"])))
        await m.refreshRuleGroup(id)
        #expect(!lists(active.id) && !blocks(m, "bad.example"))
        m.setGroup(id, enabled: false, in: other.id)
        #expect(!lists(other.id))
    }

    @Test func undoNeverReachesBehindASubscription() async throws {
        let m = try model()
        m.startRuleHistoryAnew()
        let group = try #require(m.defaultGroup).id
        _ = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("first.example")), groupID: group)))
        #expect(m.undoRuleTitle != nil)
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        #expect(m.undoRuleTitle == nil)
        _ = m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("second.example")), groupID: group))
        feed.set(.success(file(["b.example"], hosts: ["bad.example"])))
        #expect(await m.takeRuleGroup(try await m.previewRuleGroup(url: url, updating: id)) == id)
        #expect(m.undoRuleTitle == nil)
        _ = m.addRule(Rule(action: .deny, condition: RuleCondition(server: .host("third.example")), groupID: group))
        #expect(m.undoRuleTitle != nil)
        #expect(m.deleteGroup(id) && m.undoRuleTitle == nil && m.redoRuleTitle == nil)
        #expect(try await subscribe(m, file(["b.example"])) != id)
        #expect(m.rules.count { $0.condition.server == .domain("b.example") } == 1)
    }

    @Test func aRuleTheUserTookOverIsDeletedOnTheOtherMacsToo() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example", "b.example"]))
        var mine = try #require(m.rules.first { $0.condition.server == .domain("a.example") })
        let theirs = try #require(m.rules.first { $0.condition.server == .domain("b.example") })
        mine.notes = "kept"
        #expect(m.updateRule(mine) && m.deleteRules([mine.id, theirs.id]))
        #expect(m.syncTombstones.map(\.id) == [mine.id])
        await m.refreshRuleGroup(id)
        #expect(servers(m, id).isEmpty)
    }

    @Test(arguments: ["off", "report", "browsers", "profile", "deleted"]) func rulesMoveOnlyToAListThatBlocksAsMuch(state: String) async throws {
        let m = try model()
        let plain = { (count: Int) in
            #"{"name":"Feed","denied-remote-hosts":["bad.example"],"rules":[{"action":"deny","process":"any","remote-domains":[\#((0..<count).map { "\"n\($0).example\"" }.joined(separator: ","))]}]}"#
        }
        let id = try await subscribe(m, plain(20))
        let list = try list(m).id
        switch state {
        case "off": m.blocklists[0].status = .off
        case "report": m.blocklists[0].status = .reportOnly
        case "browsers": m.blocklists[0].scope = .browsersOnly
        case "profile": m.setBlocklist(list, enabled: false, in: try #require(m.activeProfileID))
        default: m.removeBlocklist(list)
        }
        #expect(state == "deleted" || m.blocklists[0].id == list)
        feed.set(.success(plain(600)))
        await m.refreshRuleGroup(id)
        #expect(servers(m, id).count == 20 && blocks(m, "n3.example"))
    }

    @Test func aRemovedListDoesNotKeepAnUpdateWaiting() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        m.removeBlocklist(try list(m).id)
        m.updateSettings(by: .user) { $0.reviewBlocklistUpdates = true }
        feed.set(.success(file(["a.example"], hosts: ["bad.example", "more.example"])))
        await m.refreshRuleGroup(id)
        #expect(m.ruleSubscriptionCheck(m.ruleSubscriptions[0])?.problem == nil && !m.blocklists.contains { $0.remoteURL == url })
    }

    @Test func aPreviewOlderThanTheGroupIsNotTaken() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"]))
        feed.set(.success(file(["a.example", "old.example"])))
        let preview = try await m.previewRuleGroup(url: url, updating: id)
        feed.set(.success(file(["a.example", "new.example"])))
        await m.refreshRuleGroup(id)
        #expect(!m.isCurrent(preview))
        #expect(await m.takeRuleGroup(preview) == nil)
        #expect(servers(m, id) == [.domain("a.example"), .domain("new.example")])
    }

    @Test func rulesListAndSubscriptionAreSavedTogether() async throws {
        let store = try Store(location: .memory)
        let m = try model(store)
        let id = try await subscribe(m, file(["a.example", "b.example"], hosts: ["bad.example"]))
        feed.set(.success(file(["b.example", "c.example"], hosts: ["other.example"])))
        await m.refreshRuleGroup(id)
        await m.flushPersistence()
        let saved = try await store.loadConfiguration()
        #expect(Set(saved.rules.filter { $0.groupID == id }.map(\.condition.server)) == [.domain("b.example"), .domain("c.example")])
        #expect(saved.groups.contains { $0.id == id } && saved.blocklists.first { $0.remoteURL == url }?.entries.map(\.value) == ["other.example"])
        let raw = try #require(try await store.setting(StoreKey.ruleSubscriptions))
        #expect(try JSONDecoder().decode([RuleGroupSubscription].self, from: Data(raw.utf8)) == m.ruleSubscriptions)
    }


    @Test func aProfileFromAnotherMacKeepsTheListWithItsGroup() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sub-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let here = try model(), there = try model()
        let id = try await subscribe(here, file(["a.example"], hosts: ["bad.example"]))
        for m in [here, there] {
            m.addSyncFolder(folder)
            m.updateSettings(by: .user) { $0.ruleSyncIncludesSettings = true }
        }
        var theirs = try #require(there.activeProfile)
        theirs.id = try #require(here.activeProfileID)
        theirs.name = "Renamed"
        there.profiles = [theirs]
        await there.writeRuleSyncFiles()
        let offer = try #require(await here.syncOffers().first)
        #expect(offer.changedProfiles.map(\.name) == ["Renamed"])
        here.applySyncOffer(offer)
        #expect(here.activeProfile?.name == "Renamed" && here.activeProfile?.enabledGroupIDs.contains(id) == true)
        #expect(try here.activeProfile?.enabledBlocklistIDs.contains(list(here).id) == true && blocks(here, "bad.example"))
    }

    private func plain(_ count: Int) -> String {
        #"{"name":"Feed","denied-remote-hosts":["bad.example"],"rules":[{"action":"deny","process":"any","remote-domains":[\#((0..<count).map { "\"n\($0).example\"" }.joined(separator: ","))]}]}"#
    }

    @Test func aRuleInItsOwnSeparatorAndTheOrderKeepRulesFromMoving() async throws {
        let m = try model()
        let id = try await subscribe(m, plain(20))
        let own = try #require(m.rules.first { $0.condition.server == .domain("n3.example") }).id
        m.assign([own], toSeparator: m.addSeparator(name: "S", color: .blue).id)
        m.setTopToBottom(true)
        feed.set(.success(plain(600)))
        await m.refreshRuleGroup(id)
        #expect(try servers(m, id).count == 600 && list(m).entries.count == 1)
        m.setTopToBottom(false)
        feed.set(.success(plain(601)))
        await m.refreshRuleGroup(id)
        #expect(try m.rules.filter { $0.groupID == id }.map(\.id) == [own] && list(m).entries.count == 601)
    }

    @Test func thePreviewCountsWhatDoesNotFitInOrder() async throws {
        let m = try model()
        m.setTopToBottom(true)
        feed.set(.success(plain(RuleGroupContent.maxRules + 7)))
        let preview = try await m.previewRuleGroup(url: url)
        #expect(preview.leftOut == 7 && preview.added.count == RuleGroupContent.maxRules && preview.entries.count == 1)
    }

    @Test func deletingTheGroupIsOneWrite() async throws {
        let store = try Store(location: .memory)
        let m = try model(store)
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        let list = try list(m)
        await m.flushPersistence()
        #expect(m.deleteGroup(id))
        await m.flushPersistence()
        let saved = try await store.loadConfiguration()
        #expect(!saved.groups.contains { $0.id == id } && !saved.rules.contains { $0.groupID == id } && !saved.blocklists.contains { $0.id == list.id })
        #expect(saved.profiles.allSatisfy { !$0.enabledGroupIDs.contains(id) && !$0.enabledBlocklistIDs.contains(list.id) })
        #expect(try await store.setting(StoreKey.ruleSubscriptions) == "[]")
    }

    @Test func aListWhoseSubscriptionIsDroppedAtLoadGoesToo() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        let saved = m.ruleSubscriptions, list = try list(m)
        let mine = Blocklist(name: "Mine", source: .imported(path: "ads.txt"), entries: [])
        m.blocklists.append(mine)
        var other = saved[0]
        (other.groupID, other.listID) = (UUID(), mine.id)
        m.restoreRuleSubscriptions(saved + [other], checks: [:])
        let lists = m.blocklists.count
        #expect(m.ruleSubscriptions == saved && [list.id, mine.id].allSatisfy { id in m.blocklists.contains { $0.id == id } })
        m.groups.removeAll { $0.id == id }
        m.rowsSkippedAtLoad = true
        m.restoreRuleSubscriptions(saved, checks: [:])
        #expect(m.ruleSubscriptions == saved && !m.dropOrphanedRuleSubscriptions() && m.blocklists.count == lists && !blocks(m, "bad.example"))
        m.rowsSkippedAtLoad = false
        m.restoreRuleSubscriptions(saved, checks: [:])
        #expect(m.ruleSubscriptions.isEmpty && m.blocklists.count == lists - 1 && !m.blocklists.contains { $0.id == list.id })
        #expect(m.profiles.allSatisfy { !$0.enabledBlocklistIDs.contains(list.id) })
    }

    @Test func aRuleThatCanMoveOnlyAtTheLastMomentGetsItsEntry() async throws {
        let m = try model()
        let id = try await subscribe(m, plain(20))
        let content = try BlocklistDownload.readRuleGroup(Data(plain(600).utf8))
        #expect(m.finishRuleGroup(content, validators: .init(), to: id, entriesDiffer: false, at: Date()))
        #expect(try servers(m, id).isEmpty && list(m).entries.count == 601 && blocks(m, "n3.example"))
    }

    @Test func anOlderArchiveDoesNotDeleteWhatCameLater() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example", "gone.example"]))
        let deleted = try #require(m.rules.first { $0.condition.server == .domain("gone.example") })
        #expect(m.deleteRules([deleted.id]))
        let old = try m.exportRulesJSON()
        feed.set(.success(file(["a.example", "gone.example", "later.example"])))
        await m.refreshRuleGroup(id)
        #expect(servers(m, id) == [.domain("a.example"), .domain("later.example")])
        try m.importRules(from: old, mode: .replace)
        #expect(servers(m, id) == [.domain("a.example")] && m.undoRuleTitle == nil)
        await m.refreshRuleGroup(id)
        #expect(feed.requests.last == .some(nil))
        #expect(servers(m, id) == [.domain("a.example"), .domain("later.example")])
        #expect(m.rules.count { $0.condition.server == .domain("a.example") } == 1)
    }

    @Test func aListInAnotherSeparatorObeysBothSchedules() async throws {
        let m = try model()
        let id = try await subscribe(m, file(["a.example"], hosts: ["bad.example"]))
        m.put(schedules: [Schedule(name: "Days"), Schedule(name: "Nights")])
        let list = try list(m).id, first = m.schedules[0].id, second = m.schedules[1].id
        let forGroup = m.addSeparator(name: "G", color: .blue), forList = m.addSeparator(name: "L", color: .blue)
        m.assignGroups([id], toSeparator: forGroup.id)
        m.assign([list], toSeparator: forList.id)
        m.setSchedule(first, ofSeparator: forGroup.id)
        #expect(m.listSchedules[list] == first && m.listGroupSchedules == nil)
        m.setSchedule(second, ofSeparator: forList.id)
        #expect(m.listSchedules[list] == second && m.engineConfiguration.listGroupSchedules == [list: first])
        m.setSchedule(first, ofSeparator: forList.id)
        #expect(m.listGroupSchedules == nil)
    }
}
