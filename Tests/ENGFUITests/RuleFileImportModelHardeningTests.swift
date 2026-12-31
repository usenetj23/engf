import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rule file import model hardening") struct RuleFileImportModelHardeningTests {
    private func model(_ store: Store? = nil, credentials: (any FeedCredentialStore)? = nil) async throws -> AppModel {
        let m = AppModel(store: try store ?? Store(location: .memory))
        if let credentials { m.feedCredentials = credentials }
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        await m.start()
        return m
    }


    @Test func listsFromDifferentFilesStayApart() async throws {
        let m = try await model()
        let a = #"{"name":"File A","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["a-only.example"]}}]}"#
        let b = #"{"name":"File B","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["b-only.example"]}}]}"#
        try m.importRuleFile(from: Data(a.utf8))
        let second = try m.importRuleFile(from: Data(b.utf8))
        #expect(second.addedBlocklists == 1 && second.updatedBlocklists == 0)
        let values = m.blocklists.flatMap(\.entries).map(\.value)
        #expect(values.contains("a-only.example"))
        #expect(values.contains("b-only.example"))
    }

    @Test func aListForOneProgramOrTurnedOffBecomesNoBlocklist() async throws {
        let m = try await model()
        let list = #""action":"deny","remote":"list","remote-list":{"hostNames":["a.example"]}"#
        let json = #"{"name":"Lists","rules":[{\#(list),"process":"/usr/bin/nc"},{\#(list),"ports":"443"},{\#(list),"disabled":true},{\#(list)}]}"#
        let summary = try m.importRuleFile(from: Data(json.utf8))
        #expect(summary.addedBlocklists == 1 && summary.skippedRules == 3 && summary.warnings.count == 3)
        #expect(m.blocklists.map(\.name).filter { $0.hasPrefix("Lists") } == ["Lists (list 4)"])
    }

    @Test func reimportingTheSameFileUpdatesItsList() async throws {
        let m = try await model()
        let first = #"{"name":"File A","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["one.example"]}}]}"#
        let second = #"{"name":"File A","rules":[{"action":"deny","remote":"list","remote-list":{"hostNames":["two.example"]}}]}"#
        try m.importRuleFile(from: Data(first.utf8))
        let summary = try m.importRuleFile(from: Data(second.utf8))
        #expect(summary.updatedBlocklists == 1 && summary.addedBlocklists == 0)
        let lists = m.blocklists.filter { $0.name == "File A (list 1)" }
        #expect(lists.count == 1)
        #expect(lists.first?.entries.map(\.value) == ["two.example"])
    }

    @Test func importRejectsRulesTheValidatorRejects() async throws {
        let m = try await model()
        var bad = Rule(action: .deny, condition: RuleCondition(server: .host("a.example"), port: .range(90, 80)),
                       groupID: UUID())
        bad.name = "reversed"
        let good = Rule(action: .deny, condition: RuleCondition(server: .host("b.example"), port: .single(22)), groupID: UUID())
        let result = RuleFileImport.Result(group: RuleGroup(name: "Checked"), rules: [bad, good], blocklists: [],
                                           warnings: [], skippedRules: 0)
        let summary = try m.importRuleFile(result)
        #expect(summary.addedRules == 1)
        #expect(summary.skippedRules == 1)
        #expect(summary.warnings.contains { $0.contains("reversed") })
        #expect(m.rules.allSatisfy { RuleValidator.validate($0).isEmpty })
    }


    private func waitUntil(_ condition: () -> Bool) async {
        for _ in 0..<200 where !condition() { try? await Task.sleep(for: .milliseconds(50)) }
    }

    @Test func dueListsAreLeftAloneWhileAutomaticUpdatesAreOff() async throws {
        let m = try await model()
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://127.0.0.1:1/list.txt")!))
        m.blocklists.append(list)

        m.settings.autoUpdateBlocklists = false
        m.refreshDueBlocklists(now: Date())
        await Task.yield()
        #expect(m.refreshingBlocklistIDs.isEmpty)
        #expect(m.blocklists.first { $0.id == list.id }?.checkedAt == nil)

        m.settings.autoUpdateBlocklists = true
        m.refreshDueBlocklists(now: Date())
        await waitUntil { m.blocklists.first { $0.id == list.id }?.checkedAt != nil }
        #expect(m.blocklists.first { $0.id == list.id }?.checkedAt != nil)
    }


    @Test func feedKeyMovesToTheCredentialStoreAndLeavesTheDatabase() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try Store(location: .file(dir.appendingPathComponent("engf.sqlite")))
        let credentials = InMemoryFeedCredentialStore()

        let first = try await model(store, credentials: credentials)
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://feeds.example/x")!),
                             entries: [BlocklistEntry("a.example")!], feedAuth: FeedAuth(username: "user", apiKey: "legacy-key"))
        first.blocklists.append(list)
        first.restoreFeedCredentials()
        #expect(credentials.apiKey(for: list.id) == "legacy-key")
        await first.flushPersistence()
        await first.stop()

        let second = try await model(store, credentials: credentials)
        #expect(second.blocklists.first { $0.id == list.id }?.feedAuth == FeedAuth(username: "user", apiKey: "legacy-key"))
        await second.stop()

        let third = try await model(store, credentials: InMemoryFeedCredentialStore())
        #expect(third.blocklists.first { $0.id == list.id }?.feedAuth == FeedAuth(username: "user", apiKey: ""))
        await third.stop()
    }

    private struct RefusingStore: FeedCredentialStore {
        func apiKey(for listID: UUID) -> String? { nil }
        func setAPIKey(_ key: String, for listID: UUID) throws { throw CocoaError(.fileWriteNoPermission) }
        func removeAPIKey(for listID: UUID) {}
    }

    @Test func aFeedKeyTheKeychainRefusesStaysWithTheListAndIsTold() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("engf.sqlite"), store = try Store(location: .file(file))
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://feeds.example/x")!), entries: [BlocklistEntry("a.example")!], feedAuth: FeedAuth(username: "user"))
        try await store.save(blocklist: list)
        try SQLiteDatabase(path: file.path).execute("UPDATE blocklists SET json = CAST(replace(CAST(json AS TEXT), '\"feedAuth\":{', '\"feedAuth\":{\"apiKey\":\"legacy-key\",') AS BLOB)")
        func launched(_ credentials: any FeedCredentialStore) async throws -> AppModel {
            let m = AppModel(store: store, evaluator: RuleEngineEvaluator())
            m.feedCredentials = credentials
            await m.load()
            return m
        }
        func saved() async throws -> String? { try await store.loadSnapshot().blocklists.first { $0.id == list.id }?.feedAuth?.apiKey }

        let refused = try await launched(RefusingStore())
        #expect(refused.lastError?.title == "Couldn’t save a key in the Keychain" && refused.lastError?.message.contains("Feed") == true)
        #expect(refused.blocklist(list.id)?.feedAuth?.apiKey == "legacy-key")
        refused.persist(.blocklist(try #require(refused.blocklist(list.id)), withEntries: false))
        await refused.flushPersistence()
        await refused.stop()
        #expect(try await saved() == "legacy-key")

        let credentials = InMemoryFeedCredentialStore()
        try credentials.setAPIKey("newer", for: list.id)
        let moved = try await launched(credentials)
        await moved.flushPersistence()
        await moved.stop()
        #expect(moved.lastError == nil && moved.blocklist(list.id)?.feedAuth?.apiKey == "newer" && credentials.apiKey(for: list.id) == "newer")
        #expect(try await saved()?.isEmpty == true)
        for name in try FileManager.default.subpathsOfDirectory(atPath: dir.path) {
            #expect((try? Data(contentsOf: dir.appendingPathComponent(name)))?.range(of: Data("legacy-key".utf8)) == nil, "\(name)")
        }
    }

    @Test func removingAListRemovesItsKey() async throws {
        let credentials = InMemoryFeedCredentialStore()
        let m = try await model(credentials: credentials)
        let list = Blocklist(name: "Feed", source: .remote(url: URL(string: "https://feeds.example/x")!),
                             feedAuth: FeedAuth(username: "", apiKey: "k"))
        m.blocklists.append(list)
        m.storeFeedCredential(list.feedAuth, for: list.id)
        #expect(credentials.apiKey(for: list.id) == "k")
        m.removeBlocklist(list.id)
        #expect(credentials.apiKey(for: list.id) == nil)
    }
}
