import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Known Trackers, subscriptions and the Trackers report") struct TrackerModelTests {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    static let catalog = (try? TrackerCatalog(url: root.appendingPathComponent("Resources/Trackers/trackers.json"))) ?? .empty

    func model(_ store: Store) -> AppModel {
        let m = AppModel(store: store)
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        m.trackerCatalog = Self.catalog
        return m
    }

    func existingUserStore() async throws -> Store {
        let store = try Store(location: .memory)
        let g = RuleGroup(name: "My Rules")
        try await store.save(groups: [g])
        try await store.save(rules: [Rule(action: .deny, condition: RuleCondition(server: .domain("ads.example")), groupID: g.id)])
        try await store.save(profiles: [Profile(name: "Default", isFallback: true, enabledGroupIDs: [g.id]),
                                        Profile(name: "Travel", enabledGroupIDs: [g.id], sortOrder: 1)])
        try await store.setSetting(StoreKey.appleServicesOffered, "1")
        return store
    }


    @Test func aNewInstallStartsWithTrackersOffAndIsAsked() async throws {
        let store = try Store(location: .memory)
        let m = model(store)
        await m.start()
        #expect(m.trackerListOfferPending && !m.hasTrackerList)
        #expect(m.activeProfile?.enabledBlocklistIDs.isEmpty == true)
        await m.flushPersistence(); await m.stop()

        let again = model(store)
        await again.start()
        #expect(again.trackerListOfferPending && !again.hasTrackerList)
        await again.stop()
    }

    @Test func aNewInstallThatAcceptsBlocksKnownTrackers() async throws {
        let store = try Store(location: .memory)
        let m = model(store)
        await m.start()
        m.acceptTrackerListOffer()
        #expect(m.trackerList?.isEnabled == true)
        #expect(m.activeProfile?.enabledBlocklistIDs.contains(TrackerCatalog.listID) == true)
        let request = ConnectionRequest(app: T.slack, host: "api.mixpanel.com", ip: nil, port: 443)
        #expect(RuleEngine(m.engineConfiguration).evaluate(request).matchedBlocklistID == TrackerCatalog.listID)
        await m.flushPersistence(); await m.stop()

        let again = model(store)
        await again.start()
        #expect(again.blocklists.count == 1 && !again.trackerListOfferPending)
        await again.stop()
    }

    @Test func aNewInstallThatDeclinesIsNotAskedAgain() async throws {
        let store = try Store(location: .memory)
        let m = model(store)
        await m.start()
        m.declineTrackerListOffer()
        await m.flushPersistence(); await m.stop()

        let again = model(store)
        await again.start()
        #expect(!again.trackerListOfferPending && !again.hasTrackerList)
        await again.stop()
    }

    @Test func anExistingUserIsOfferedOnceAndCanSayYes() async throws {
        let store = try await existingUserStore()
        let m = model(store)
        await m.start()
        #expect(m.trackerListOfferPending && !m.hasTrackerList)
        m.acceptTrackerListOffer()
        #expect(!m.trackerListOfferPending && m.trackerList?.isEnabled == true)
        #expect(m.profiles.allSatisfy { $0.enabledBlocklistIDs.contains(TrackerCatalog.listID) })
        await m.flushPersistence(); await m.stop()

        let again = model(store)
        await again.start()
        #expect(!again.trackerListOfferPending && again.hasTrackerList)
        await again.stop()
    }

    @Test func decliningIsRememberedAndTheSwitchCanAddItLater() async throws {
        let store = try await existingUserStore()
        let m = model(store)
        await m.start()
        m.declineTrackerListOffer()
        await m.flushPersistence(); await m.stop()

        let again = model(store)
        await again.start()
        #expect(!again.trackerListOfferPending && !again.hasTrackerList)
        again.setTrackerListEnabled(true)
        #expect(again.trackerList?.isEnabled == true)
        again.removeBlocklist(TrackerCatalog.listID)
        #expect(again.hasTrackerList, "the built-in list is turned off, never removed")
        await again.stop()
    }

    @Test func anUpdatedCatalogRefreshesTheListAndKeepsTheUsersChoices() async throws {
        let store = try Store(location: .memory)
        var old = Self.catalog.makeList(enabled: false, updatedAt: Date(timeIntervalSince1970: 0), sortOrder: 3)
        old.source = .builtIn(version: 0)
        old.entries = [BlocklistEntry("*.retired-tracker.example")!]
        try await store.save(blocklist: old)
        try await store.setSetting(StoreKey.trackerListOffered, "1")
        let m = model(store)
        await m.start()
        let list = try #require(m.trackerList)
        #expect(list.source == .builtIn(version: Self.catalog.version) && !list.isEnabled && list.sortOrder == 3)
        #expect(Set(list.entries.map(\.value)) == Set(Self.catalog.blocklistEntries.map(\.value)))
        #expect(list.updatedAt > Date(timeIntervalSince1970: 0))
        await m.stop()
    }

    @Test func aCatalogChangedWithoutANewVersionStillRefreshesTheList() async throws {
        let store = try Store(location: .memory)
        var old = Self.catalog.makeList(enabled: true, updatedAt: Date(timeIntervalSince1970: 0), sortOrder: 0)
        old.entries.removeLast()
        old.entries.append(BlocklistEntry("*.retired-tracker.example")!)
        try await store.save(blocklist: old)
        try await store.setSetting(StoreKey.trackerListOffered, "1")
        let m = model(store)
        await m.start()
        let list = try #require(m.trackerList)
        #expect(Set(list.entries) == Set(Self.catalog.blocklistEntries) && list.updatedAt > Date(timeIntervalSince1970: 0))
        await m.flushPersistence(); await m.stop()

        let again = model(store)
        await again.start()
        let reloaded = try #require(again.trackerList)
        #expect(abs(reloaded.updatedAt.timeIntervalSince(list.updatedAt)) < 0.001, "the same catalog changes nothing")
        await again.stop()
    }

    @Test func theSwitchFollowsTheActiveProfile() async throws {
        let m = model(try await existingUserStore())
        await m.start()
        m.declineTrackerListOffer()
        #expect(!m.isTrackerListBlocking)
        m.setTrackerListEnabled(true)
        let active = try #require(m.activeProfile), other = try #require(m.profiles.first { $0.id != active.id })
        #expect(m.isTrackerListBlocking && m.profiles.allSatisfy { $0.enabledBlocklistIDs.contains(TrackerCatalog.listID) })

        m.setBlocklist(TrackerCatalog.listID, enabled: false, in: active.id)
        m.setBlocklist(TrackerCatalog.listID, enabled: false, in: other.id)
        #expect(m.trackerList?.isEnabled == true && !m.isTrackerListBlocking, "turned on, but this profile leaves it out")
        m.setTrackerListEnabled(true)
        #expect(m.isTrackerListBlocking)
        #expect(m.profiles.first { $0.id == other.id }?.enabledBlocklistIDs.contains(TrackerCatalog.listID) == false, "other profiles keep their choice")

        m.setTrackerListEnabled(false)
        #expect(!m.isTrackerListBlocking && m.trackerList?.isEnabled == false)
        await m.stop()
    }


    @Test func aDownloadReplacesEntriesOnlyWhenTheyChangeAndAFailureKeepsThem() async throws {
        let store = try Store(location: .memory)
        let url = URL(string: "https://lists.example/ads.txt")!
        let t0 = Date(timeIntervalSince1970: (Date().timeIntervalSince1970 - 86_400).rounded())
        let list = Blocklist(name: "ads.txt", source: .remote(url: url), entries: BlocklistParser.parse("a.example\nb.example").entries, updatedAt: t0, checkedAt: t0)
        try await store.save(blocklist: list)
        let m = model(store)
        await m.start()
        let i = try #require(m.blocklists.firstIndex { $0.id == list.id })

        m.apply(.success(BlocklistParser.parse("b.example\na.example\nnot a domain")), toListAt: i, at: t0.addingTimeInterval(60))
        #expect(m.blocklists[i].updatedAt == t0, "same entries, so the filter is not sent the list again")
        #expect(m.blocklists[i].checkedAt == t0.addingTimeInterval(60) && m.blocklists[i].skippedLines == 1)

        m.apply(.failure(BlocklistDownload.Failure.http(503)), toListAt: i, at: t0.addingTimeInterval(120))
        #expect(m.blocklists[i].entries.count == 2 && m.blocklists[i].updatedAt == t0)
        #expect(m.blocklists[i].lastError == BlocklistDownload.Failure.http(503).localizedDescription)
        #expect(m.blocklists[i].statusTitle == "Update failed")

        m.apply(.success(BlocklistParser.parse("c.example")), toListAt: i, at: t0.addingTimeInterval(180))
        #expect(m.blocklists[i].entries.map(\.value) == ["c.example"] && m.blocklists[i].updatedAt == t0.addingTimeInterval(180))
        #expect(m.blocklists[i].lastError == nil)
        await m.flushPersistence(); await m.stop()

        let again = model(store)
        await again.start()
        let saved = try #require(again.blocklists.first { $0.id == list.id })
        #expect(saved.entries.map(\.value) == ["c.example"] && saved.remoteURL == url && saved.checkedAt == t0.addingTimeInterval(180))
        await again.stop()
    }

    @Test func aDownloadDropsEntriesThatWouldCutOffTheNetwork() async throws {
        let store = try Store(location: .memory)
        let url = URL(string: "https://lists.example/ads.txt")!
        let t0 = Date(timeIntervalSince1970: (Date().timeIntervalSince1970 - 86_400).rounded())
        let list = Blocklist(name: "ads.txt", source: .remote(url: url), entries: BlocklistParser.parse("a.example").entries, updatedAt: t0, checkedAt: t0)
        try await store.save(blocklist: list)
        let m = model(store)
        await m.start()
        let i = try #require(m.blocklists.firstIndex { $0.id == list.id })

        let parsed = BlocklistParser.parse("ads.example\n0.0.0.0/0\n::/0\n127.0.0.1/8\n192.168.0.0/16")
        m.apply(.success(parsed), toListAt: i, at: t0.addingTimeInterval(60))

        #expect(m.blocklists[i].entries.map(\.value) == ["ads.example"], "the dangerous ranges never reach the index")
        #expect(m.blocklists[i].skippedLines == 4, "the dropped ranges are counted among the skipped lines")
        let excessive = BlocklistParser.parse((11...99).map { "\($0).0.0.0/8" }.joined(separator: "\n") + "\nads.example\nnew.example")
        m.apply(.success(excessive), toListAt: i, at: t0.addingTimeInterval(120))
        #expect(m.blocklists[i].entries.map(\.value) == ["ads.example"])
        #expect(m.blocklists[i].lastError == BlocklistDownload.Failure.coversTooMuch.errorDescription)
        await m.flushPersistence(); await m.stop()

        let again = model(store)
        await again.start()
        #expect(again.blocklists.first { $0.id == list.id }?.entries.map(\.value) == ["ads.example"])
        await again.stop()
    }

    @Test func aFirstSubscriptionDropsEntriesThatWouldCutOffTheNetwork() throws {
        let url = URL(string: "https://lists.example/ads.txt")!
        let parsed = BlocklistParser.parse("ads.example\n0.0.0.0/0\n::/0\n127.0.0.1/8\n192.168.0.0/16")
        let list = try AppModel.subscribedList(url: url, name: nil, parsed: parsed, auth: nil, csvColumn: nil, at: Date())

        #expect(list.entries.map(\.value) == ["ads.example"], "the dangerous ranges never reach the stored list")
        #expect(list.skippedLines == 4, "the dropped ranges are counted among the skipped lines")
    }

    @Test func anUncheckedCopyIsCheckedLater() async throws {
        let store = try Store(location: .memory)
        let t0 = Date(timeIntervalSince1970: (Date().timeIntervalSince1970 - 86_400).rounded())
        var list = Blocklist(name: "old", source: .remote(url: URL(string: "https://lists.example/old.txt")!),
                             entries: BlocklistParser.parse("ads.example\n0.0.0.0/0").entries, updatedAt: t0, checkedAt: t0)
        list.etag = "x"
        #expect(AppModel.validators(of: list) == nil)
        try await store.save(blocklist: list)
        let m = model(store)
        await m.start()
        let i = try #require(m.blocklists.firstIndex { $0.id == list.id })
        let excessive = BlocklistParser.parse((11...99).map { "\($0).0.0.0/8" }.joined(separator: "\n"))
        m.apply(.success(excessive), toListAt: i, at: t0.addingTimeInterval(60))
        #expect(m.blocklists[i].entries.map(\.value) == ["ads.example"] && m.blocklists[i].lastError != nil)
        #expect(AppModel.validators(of: m.blocklists[i])?.etag == "x")

        try m.stagedStore.save(PendingBlocklistUpdate(listID: list.id, result: BlocklistParser.parse("new.example\n192.168.0.0/16"), receivedAt: t0))
        m.stagedBlocklistUpdates[list.id] = StagedBlocklistSummary(added: 1, removed: 1, receivedAt: t0)
        await m.applyStagedUpdate(list.id, reviewed: t0)
        #expect(m.blocklists[i].entries.map(\.value) == ["new.example"] && m.blocklists[i].skippedLines == 1)
        try m.stagedStore.save(PendingBlocklistUpdate(listID: list.id, result: excessive, receivedAt: t0))
        m.stagedBlocklistUpdates[list.id] = StagedBlocklistSummary(added: 1, removed: 1, receivedAt: t0)
        await m.applyStagedUpdate(list.id, reviewed: t0)
        #expect(m.blocklists[i].entries.map(\.value) == ["new.example"] && m.blocklists[i].lastError != nil)
        await m.stop()
    }


    func reportModel() -> AppModel {
        let m = T.model()
        m.trackerCatalog = Self.catalog
        m.handle(.opened(T.flow(T.slack, host: "api.mixpanel.com", ip: "203.0.113.1", count: 3)))
        m.handle(.opened(T.flow(T.slack, host: "www.google-analytics.com", ip: "203.0.113.2", action: .deny, count: 2)))
        m.handle(.opened(T.flow(T.slack, host: "api.onesignal.com", ip: "203.0.113.5")))
        m.handle(.opened(T.flow(T.browser, host: "ssl.google-analytics.com", ip: "203.0.113.3")))
        m.handle(.opened(T.flow(T.browser, host: "www.site.example", ip: "203.0.113.4", count: 9)))
        m.handle(.opened(T.flow(T.browser, host: "crashlytics.com", ip: "203.0.113.6", ago: 3 * 86_400)))
        m.refreshConnections()
        return m
    }

    @Test func theReportGroupsTrackersByAppAndCompany() throws {
        let m = reportModel()
        let day = m.trackerReport(range: .h24)
        #expect(day.apps.map(\.app.name) == ["Slack", "Browser"])
        let slack = try #require(day.apps.first)
        #expect(slack.contacts.map(\.host) == ["api.mixpanel.com", "www.google-analytics.com", "api.onesignal.com"])
        #expect(slack.allowed == 4 && slack.blocked == 2 && slack.trackerCount == 3)
        #expect(slack.companies == ["Google", "Mixpanel", "OneSignal"])
        let google = try #require(day.companies.first { $0.company == "Google" })
        #expect(google.appCount == 2 && google.connections == 3 && google.blocked == 2)
        #expect(day.companies.map(\.company) == ["Google", "Mixpanel", "OneSignal"], "most connections first, then by name")

        let all = m.trackerReport(range: .all)
        #expect(all.apps.first { $0.app.id == T.browser.id }?.contacts.map(\.host).sorted() == ["crashlytics.com", "ssl.google-analytics.com"])
        #expect(all.companies.first { $0.company == "Google" }?.trackers == ["Crashlytics", "Google Analytics"])
    }

    @Test func theSwitchBlocksAnAppsTrackersExceptNeededOnes() throws {
        let m = reportModel()
        #expect(m.trackerBlocking(for: T.slack) == TrackerBlocking(blockable: 2, blocked: 0, needed: ["OneSignal"]))
        m.setTrackersBlocked(true, for: T.slack)
        #expect(m.trackerBlocking(for: T.slack).isOn)
        let group = try #require(m.group(id: AppModel.blockedTrackersGroupID))
        #expect(group.name == "Blocked Trackers" && m.profiles.allSatisfy { $0.enabledGroupIDs.contains(group.id) })
        let made = m.rules.filter { $0.groupID == group.id }
        #expect(Set(made.map(\.condition.server)) == [.domain("api.mixpanel.com"), .domain("google-analytics.com")])
        #expect(made.allSatisfy { $0.action == .deny && $0.condition.app == .app(T.slack.ref()) })

        let engine = RuleEngine(m.engineConfiguration)
        #expect(engine.evaluate(ConnectionRequest(app: T.slack, host: "api.mixpanel.com", ip: nil, port: 443)).action == .deny)
        #expect(engine.evaluate(ConnectionRequest(app: T.slack, host: "api.onesignal.com", ip: nil, port: 443)).matchedRuleID == nil)
        #expect(engine.evaluate(ConnectionRequest(app: T.browser, host: "ssl.google-analytics.com", ip: nil, port: 443)).matchedRuleID == nil)

        m.setTrackersBlocked(true, for: T.slack)
        #expect(m.rules.filter { $0.groupID == group.id }.count == 2, "turning it on twice adds nothing")
        m.setTrackersBlocked(false, for: T.slack)
        #expect(m.rules.allSatisfy { $0.groupID != group.id } && !m.trackerBlocking(for: T.slack).isOn)
    }

    @Test func lockedSettingsKeepTheTrackerRulesButStillBlockMore() throws {
        let m = reportModel()
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.setTrackersBlocked(true, for: T.slack)
        #expect(m.trackerBlocking(for: T.slack).isOn, "blocking adds rules, which the lock allows")
        m.setTrackersBlocked(false, for: T.slack)
        #expect(m.trackerBlocking(for: T.slack).isOn && m.lastError?.title == "Settings are locked")
        m.unlockSettings()
        m.setTrackersBlocked(false, for: T.slack)
        #expect(!m.trackerBlocking(for: T.slack).isOn)
    }

    func reportModelWithWebAllow() -> (AppModel, Rule) {
        let m = reportModel()
        let mine = RuleGroup(name: "My Rules")
        m.groups.append(mine)
        for index in m.profiles.indices { m.profiles[index].enabledGroupIDs.insert(mine.id) }
        let web = Rule(action: .allow, condition: RuleCondition(app: .app(T.slack.ref()), port: .single(443), transport: .tcp),
                       groupID: mine.id)
        m.rules.append(web)
        return (m, web)
    }

    @Test func trackerBlocksDecideBeforeAnAppsWebAllowTopToBottom() throws {
        let (m, web) = reportModelWithWebAllow()
        m.setTopToBottom(true)
        m.setTrackersBlocked(true, for: T.slack)
        let order = try #require(m.evaluationOrder)
        let blocks = m.trackerRules(for: T.slack).map(\.id)
        let webPlace = try #require(order.firstIndex(of: web.id))
        #expect(blocks.count == 2 && blocks.allSatisfy { id in order.firstIndex(of: id).map { $0 < webPlace } == true })
        let engine = RuleEngine(m.engineConfiguration)
        let tracker = engine.evaluate(ConnectionRequest(app: T.slack, host: "api.mixpanel.com", ip: nil, port: 443))
        #expect(tracker.action == .deny && tracker.matchedRuleID.map(blocks.contains) == true)
        #expect(engine.evaluate(ConnectionRequest(app: T.slack, host: "www.site.example", ip: nil, port: 443)).matchedRuleID == web.id)
    }

    @Test func trackerBlocksDecideBeforeAnAppsWebAllowByPrecedence() throws {
        let (m, web) = reportModelWithWebAllow()
        m.setTrackersBlocked(true, for: T.slack)
        #expect(!m.isTopToBottom)
        let engine = RuleEngine(m.engineConfiguration)
        #expect(engine.evaluate(ConnectionRequest(app: T.slack, host: "api.mixpanel.com", ip: nil, port: 443)).action == .deny)
        #expect(engine.evaluate(ConnectionRequest(app: T.slack, host: "www.site.example", ip: nil, port: 443)).matchedRuleID == web.id)
    }

    @Test func theSwitchAlsoBlocksTrackersKeptOffTheList() throws {
        let m = T.model()
        m.trackerCatalog = Self.catalog
        m.handle(.opened(T.flow(T.slack, host: "launches.appsflyer.com", ip: "203.0.113.7", count: 2)))
        m.refreshConnections()
        let slack = try #require(m.trackerReport(range: .h24).apps.first)
        #expect(slack.companies == ["AppsFlyer"] && slack.connections == 2)

        m.setTrackersBlocked(true, for: T.slack)
        #expect(m.rules.filter { $0.groupID == AppModel.blockedTrackersGroupID }.map(\.condition.server) == [.domain("appsflyer.com")])
        let engine = RuleEngine(m.engineConfiguration)
        #expect(engine.evaluate(ConnectionRequest(app: T.slack, host: "launches.appsflyer.com", ip: nil, port: 443)).action == .deny)
    }

    @Test(arguments: [false, true]) func newTrackersAreBlockedAlsoWithoutTheLibrary(isTopToBottom: Bool) {
        let (m, _) = reportModelWithWebAllow()
        m.setTopToBottom(isTopToBottom)
        m.setTrackersBlocked(true, for: T.slack)
        m.handle(.opened(T.flow(T.slack, host: "api.amplitude.com", ip: "203.0.113.8")))
        m.refreshConnections()
        m.isSetupLost = true
        m.lastError = nil
        m.extendTrackerBlocks()
        let count = m.rules.count
        m.extendTrackerBlocks()
        #expect(m.rules.count == count && m.lastError == nil, "one rule, and no window each minute")
        #expect(RuleEngine(m.engineConfiguration).evaluate(ConnectionRequest(app: T.slack, host: "api.amplitude.com", ip: nil, port: 443)).action == .deny)
    }

    @Test func aBlockedAppsNewTrackersAreBlockedToo() throws {
        let m = reportModel()
        let group = AppModel.blockedTrackersGroupID
        m.extendTrackerBlocks()
        #expect(m.rules.allSatisfy { $0.groupID != group }, "nothing happens for apps whose switch is off")

        m.setTrackersBlocked(true, for: T.slack)
        let mixpanel = try #require(m.rules.first { $0.groupID == group && $0.condition.server == .domain("api.mixpanel.com") })
        m.setRuleEnabled(mixpanel.id, false)
        m.handle(.opened(T.flow(T.slack, host: "api.amplitude.com", ip: "203.0.113.8")))
        m.handle(.opened(T.flow(T.browser, host: "api.amplitude.com", ip: "203.0.113.8")))
        m.refreshConnections()
        #expect(!m.trackerBlocking(for: T.slack).isOn)

        m.extendTrackerBlocks()
        let made = m.rules.filter { $0.groupID == group }
        #expect(Set(made.map(\.condition.server)) == [.domain("api.mixpanel.com"), .domain("google-analytics.com"), .domain("api.amplitude.com")])
        #expect(made.allSatisfy { $0.condition.app == .app(T.slack.ref()) }, "the browser's switch is off")
        #expect(m.rule(id: mixpanel.id)?.isEnabled == false)
        m.extendTrackerBlocks()
        #expect(m.rules.filter { $0.groupID == group }.count == 3)
    }

    @Test func extendingSeveralAppsAtOnceKeepsTheGroupInOrder() throws {
        let m = reportModel()
        let group = AppModel.blockedTrackersGroupID
        m.setTrackersBlocked(true, for: T.slack)
        m.setTrackersBlocked(true, for: T.browser)
        let before = m.rules.filter { $0.groupID == group }
        m.handle(.opened(T.flow(T.slack, host: "api.amplitude.com", ip: "203.0.113.8")))
        m.handle(.opened(T.flow(T.browser, host: "api.amplitude.com", ip: "203.0.113.8")))
        m.refreshConnections()

        m.extendTrackerBlocks()
        let after = m.rules.filter { $0.groupID == group }
        #expect(after.count == before.count + 2)
        #expect(Set(after.map(\.sortOrder)).count == after.count, "no two rules share a place")
        let added = after.filter { rule in !before.contains { $0.id == rule.id } }
        #expect(added.allSatisfy { $0.condition.server == .domain("api.amplitude.com") && $0.action == .deny && $0.isEnabled })
        #expect(Set(added.map(\.condition.app)) == [.app(T.slack.ref()), .app(T.browser.ref())])
        #expect(added.allSatisfy { rule in rule.sortOrder > before.map(\.sortOrder).max() ?? -1 })
        #expect(added.allSatisfy { $0.notes == "Tracker of Amplitude, blocked from the Trackers report." })
    }

    @Test func extendingGivesADomainOneRuleWhenAppsShareARule() throws {
        let m = reportModel()
        let group = AppModel.blockedTrackersGroupID
        let helper = AppIdentity(name: "Notes Helper", bundleID: "com.example.notes.helper",
                                 path: "/Applications/Notes.app/Contents/Library/Helper", signing: T.slack.signing)
        let app = AppIdentity(name: "Notes", bundleID: "com.example.notes", path: "/Applications/Notes.app/Contents/MacOS/Notes",
                              helperBundleID: "com.example.notes.helper", signing: T.slack.signing)
        #expect(helper.ref().matches(app) && !app.ref().matches(helper))
        m.handle(.opened(T.flow(helper, host: "api.mixpanel.com", ip: "203.0.113.1")))
        m.refreshConnections()
        m.setTrackersBlocked(true, for: helper)
        m.handle(.opened(T.flow(helper, host: "api.amplitude.com", ip: "203.0.113.8", count: 20)))
        m.handle(.opened(T.flow(app, host: "api.amplitude.com", ip: "203.0.113.8")))
        m.refreshConnections()

        m.extendTrackerBlocks()
        #expect(m.rules.filter { $0.groupID == group && $0.condition.server == .domain("api.amplitude.com") }.count == 1)
    }
}
