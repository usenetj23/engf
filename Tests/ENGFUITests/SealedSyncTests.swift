import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Rule sync sealed for trusted Macs") struct SealedSyncTests {
    private let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sealed-\(UUID().uuidString)")

    init() throws { try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true) }

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.addSyncFolder(folder)
        m.setSealedSync(true)
        return m
    }

    private func addRule(_ m: AppModel, _ domain: String) throws {
        let group = try #require(m.defaultGroup)
        _ = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .domain(domain), port: .any,
                                        transport: .any, direction: .outgoing), createdAt: Date().addingTimeInterval(-100), groupID: group.id)))
    }

    private var files: [String] { (try? FileManager.default.contentsOfDirectory(atPath: folder.path)) ?? [] }

    @Test func rulesReachOnlyATrustedMacAndNeverInPlainText() async throws {
        guard #available(macOS 26, *) else { return }
        let first = try model(), second = try model()
        try addRule(first, "ads.example")
        await first.writeRuleSyncFiles()
        await second.writeRuleSyncFiles()
        #expect(files.allSatisfy { $0.hasSuffix(SyncCard.fileSuffix) } && files.count == 2)
        let card = try #require(await second.untrustedSyncCards().first)
        #expect(card.fingerprint == first.ownSyncFingerprint)

        first.trustSyncPeer(try #require(await first.untrustedSyncCards().first))
        second.trustSyncPeer(card)
        await first.writeRuleSyncFiles()
        let sealed = try #require(files.first { $0.hasSuffix(SyncSeal.fileSuffix) })
        let bytes = try Data(contentsOf: folder.appendingPathComponent(sealed))
        #expect(bytes.range(of: Data("ads.example".utf8)) == nil)
        let offers = await second.syncOffers()
        #expect(offers.count == 1 && offers.first?.added.count == 1 && offers.first?.problem == nil)
    }

    @Test func aPlainFileIsNotReadAndAStrangerIsReported() async throws {
        guard #available(macOS 26, *) else { return }
        let second = try model()
        let plain = try model()
        plain.setSealedSync(false)
        try addRule(plain, "ads.example")
        await plain.writeRuleSyncFiles()
        #expect(files.contains { $0.hasSuffix(RuleSync.fileSuffix) })
        #expect(await second.syncOffers().isEmpty)

        let stranger = try model()
        try addRule(stranger, "ads.example")
        await second.writeRuleSyncFiles()
        stranger.trustSyncPeer(try #require(await stranger.untrustedSyncCards().first { $0.id == second.settings.ruleSyncID }))
        await stranger.writeRuleSyncFiles()
        let offers = await second.syncOffers()
        #expect(offers.count == 1 && offers.first?.problem == SyncSeal.Failure.untrustedSender.errorDescription)
    }

    private func pair() async throws -> (AppModel, AppModel) {
        let first = try model(), second = try model()
        try addRule(first, "ads.example")
        await first.writeRuleSyncFiles()
        await second.writeRuleSyncFiles()
        first.trustSyncPeer(try #require(await first.untrustedSyncCards().first))
        second.trustSyncPeer(try #require(await second.untrustedSyncCards().first))
        await first.writeRuleSyncFiles()
        return (first, second)
    }

    @Test func aNewFolderGetsTheSealedFileAndTurningItOffTakesItAway() async throws {
        guard #available(macOS 26, *) else { return }
        let (first, _) = try await pair()
        let other = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sealed-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
        first.addSyncFolder(other)
        await first.writeRuleSyncFiles()
        let there = try FileManager.default.contentsOfDirectory(atPath: other.path)
        #expect(there.contains { $0.hasSuffix(SyncSeal.fileSuffix) } && there.contains { $0.hasSuffix(SyncCard.fileSuffix) })

        first.setSealedSync(false)
        await first.writeRuleSyncFiles()
        let tag = "(\(first.settings.ruleSyncID.prefix(8)))"
        let mine = files.filter { $0.contains(tag) }
        #expect(mine.count == 1 && mine[0].hasSuffix(RuleSync.fileSuffix))
    }

    @Test func theCardIsNotRewrittenAndAPipeIsNotOpened() async throws {
        guard #available(macOS 26, *) else { return }
        let (first, second) = try await pair()
        let card = try #require(files.first { $0.contains("(\(first.settings.ruleSyncID.prefix(8)))") && $0.hasSuffix(SyncCard.fileSuffix) })
        let url = folder.appendingPathComponent(card)
        let before = try FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date
        try addRule(first, "more.example")
        await first.writeRuleSyncFiles()
        #expect(try FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date == before)

        #expect(mkfifo(folder.appendingPathComponent("planted (deadbeef)\(SyncSeal.fileSuffix)").path, 0o600) == 0)
        #expect(mkfifo(folder.appendingPathComponent("planted (deadbeef)\(SyncCard.fileSuffix)").path, 0o600) == 0)
        #expect(await second.syncOffers().count == 1)
        #expect(await second.untrustedSyncCards().isEmpty)
    }

    @Test func aKeychainThatCannotBeReadMakesNoNewKeys() async throws {
        guard #available(macOS 26, *) else { return }
        let m = try model()
        let fingerprint = try #require(m.ownSyncFingerprint)
        let original = m.syncKeyStore
        m.cachedSyncIdentity = nil
        m.syncKeyStore = RefusingStore()
        #expect(m.syncIdentity() == nil && m.ownSyncFingerprint == nil)
        m.syncKeyStore = original
        #expect(m.ownSyncFingerprint == fingerprint)
        m.cachedSyncIdentity = nil
        m.syncKeyStore = InMemoryFeedCredentialStore()
        #expect(m.ownSyncFingerprint == nil)
    }
}

private struct RefusingStore: FeedCredentialStore {
    struct Locked: Error {}
    func apiKey(for listID: UUID) -> String? { nil }
    func setAPIKey(_ key: String, for listID: UUID) throws { Issue.record("must not write new keys") }
    func removeAPIKey(for listID: UUID) {}
    func storedKey(for listID: UUID) throws -> String? { throw Locked() }
}
