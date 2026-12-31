import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Shrunken blocklist downloads") struct ShrunkenBlocklistTests {
    private final class Posted { var bodies: [String] = [] }

    private let posted = Posted()
    private let t0 = Date(timeIntervalSince1970: (Date().timeIntervalSince1970 - 86_400).rounded())

    private func file(_ count: Int, extra: String = "", etag: String? = nil) -> BlocklistParser.Result {
        var parsed = BlocklistParser.parse((0..<count).map { "ads\($0).example" }.joined(separator: "\n") + "\n" + extra)
        parsed.etag = etag
        return parsed
    }

    private func list(_ entries: BlocklistEntries) -> Blocklist {
        var list = Blocklist(name: "Ads", source: .remote(url: URL(string: "https://lists.example/ads.txt")!), entries: entries, updatedAt: t0, checkedAt: t0)
        list.etag = "\"whole\""
        return list
    }

    private func model(_ list: Blocklist, store: Store? = nil) throws -> AppModel {
        let m = AppModel(store: try store ?? Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.watchesNetwork = false; m.loginItem = NoLoginItem()
        m.bootstrapDefaults()
        m.isLoaded = true
        m.postNotification = { [posted] _, body, _ in posted.bodies.append(body) }
        m.blocklists = [list]
        return m
    }

    private func download(_ parsed: BlocklistParser.Result, _ m: AppModel, after seconds: TimeInterval = 60) async {
        m.apply(.success(parsed), toListAt: 0, at: t0.addingTimeInterval(seconds))
        await m.stagedWork(m.blocklists[0].id)
    }

    private func approve(_ m: AppModel) async {
        let id = m.blocklists[0].id
        guard let waiting = m.stagedBlocklistUpdates[id] else { Issue.record("nothing waits"); return }
        await m.applyStagedUpdate(id, reviewed: waiting.receivedAt)
    }

    @Test func itWaitsWhileTheLastCopyBlocks() async throws {
        let m = try model(list(file(20).entries))
        await download(file(9, etag: "\"cut\""), m)
        let list = m.blocklists[0]
        #expect(list.entries.count == 20 && list.updatedAt == t0 && list.isEnabled)
        #expect(list.etag == "\"whole\"", "the cut file's validator would keep the list from ever recovering")
        #expect(m.stagedBlocklistUpdates[list.id]?.removed == 11)
        #expect(list.updateProblem?.contains("9 entries instead of 20") == true && list.lastError == nil)
        #expect(posted.bodies.count == 1 && posted.bodies[0].contains("9 entries instead of 20"))
        #expect(!BlocklistDownload.isDue(list, now: t0.addingTimeInterval(2 * 3_600)))
    }

    @Test func halfOrASmallListIsTakenAsBefore() async throws {
        let half = try model(list(file(20).entries))
        await download(file(10), half)
        #expect(half.blocklists[0].entries.count == 10 && half.blocklists[0].updateProblem == nil)
        await download(file(5), half, after: 120)
        #expect(half.blocklists[0].entries.count == 5)
        let small = try model(list(file(9).entries))
        await download(file(1), small)
        #expect(small.blocklists[0].entries.count == 1 && posted.bodies.isEmpty)
    }

    @Test func approvalTakesItAndTheNextDownloadComesWhole() async throws {
        let m = try model(list(file(20).entries))
        await download(file(3, etag: "\"cut\""), m)
        await approve(m)
        let list = m.blocklists[0]
        #expect(list.entries.count == 3 && list.updateProblem == nil && m.stagedBlocklistUpdates.isEmpty)
        #expect(list.etag == nil)
        await download(file(3, etag: "\"cut\""), m, after: 120)
        #expect(m.blocklists[0].etag == "\"cut\"" && m.blocklists[0].updateProblem == nil && posted.bodies.count == 1)
    }

    @Test func holdKeepsTheListAndTheSameFileIsNoNewNotice() async throws {
        let m = try model(list(file(20).entries))
        let id = m.blocklists[0].id
        await download(file(3), m)
        m.holdStagedUpdate(id)
        #expect(m.stagedBlocklistUpdates.isEmpty && m.blocklists[0].entries.count == 20)
        await download(file(3), m, after: 120)
        m.apply(.failure(BlocklistDownload.Failure.http(503)), toListAt: 0, at: t0.addingTimeInterval(180))
        #expect(m.blocklists[0].updateProblem == BlocklistDownload.Failure.http(503).localizedDescription)
        let heard = posted.bodies.count
        await download(file(4), m, after: 240)
        #expect(m.stagedBlocklistUpdates[id]?.removed == 16, "it can still be reviewed")
        #expect(heard == 2 && posted.bodies.count == heard, "one for the update, one for the failure")
    }

    @Test func aWholeDownloadReplacesTheWaitingOne() async throws {
        let m = try model(list(file(20).entries))
        let id = m.blocklists[0].id
        await download(file(3), m)
        await download(file(21, etag: "\"new\""), m, after: 120)
        #expect(m.blocklists[0].entries.count == 21 && m.blocklists[0].etag == "\"new\"" && m.blocklists[0].updateProblem == nil)
        #expect(m.stagedBlocklistUpdates.isEmpty && m.stagedStore.load(id) == nil)
        for answer in [Result<BlocklistParser.Result, Error>.success(file(21)), .failure(BlocklistDownload.Failure.notModified)] {
            await download(file(3), m, after: 180)
            #expect(m.stagedBlocklistUpdates[id] != nil)
            m.apply(answer, toListAt: 0, at: t0.addingTimeInterval(240))
            #expect(m.stagedBlocklistUpdates.isEmpty && m.stagedStore.load(id) == nil && m.blocklists[0].updateProblem == nil)
        }
        #expect(posted.bodies.count == 3)
    }

    @Test func anOvertakenUpdateDoesNotComeBack() async throws {
        let m = try model(list(file(20).entries))
        let id = m.blocklists[0].id
        m.apply(.success(file(3)), toListAt: 0, at: t0.addingTimeInterval(60))
        m.apply(.success(file(4)), toListAt: 0, at: t0.addingTimeInterval(70))
        await m.stagedWork(id)
        #expect(m.stagedStore.load(id)?.entries.count == 4 && m.stagedBlocklistUpdates[id]?.removed == 16)
        m.apply(.success(file(3)), toListAt: 0, at: t0.addingTimeInterval(80))
        m.apply(.success(file(21)), toListAt: 0, at: t0.addingTimeInterval(90))
        await m.stagedWork(id)
        #expect(m.stagedStore.load(id) == nil && m.stagedBlocklistUpdates.isEmpty)
    }

    @Test func rangesThatBlockTooMuchCountOnNeitherSide() async throws {
        let broad = "0.0.0.0/0\n::/0\n127.0.0.0/8\n192.168.0.0/16\n10.0.0.0/8\n172.16.0.0/12\n169.254.0.0/16"
        let m = try model(list(file(20).entries))
        await download(file(5, extra: broad), m)
        #expect(m.blocklists[0].entries.count == 20 && m.blocklists[0].heldUpdateCount == 5)
        let old = try model(list(file(6, extra: broad).entries))
        await download(file(6), old)
        #expect(old.blocklists[0].entries.count == 6 && old.blocklists[0].updateProblem == nil)
        let kept = try model(list(file(20, extra: broad).entries))
        await download(file(3), kept)
        #expect(kept.blocklists[0].entries.count == 20 && kept.blocklists[0].heldUpdateCount == 3)
    }

    @Test func withReviewOnTheReasonAndTheNoticeStillCome() async throws {
        let m = try model(list(file(20).entries))
        m.updateSettings(by: .user) { $0.reviewBlocklistUpdates = true }
        let id = m.blocklists[0].id
        await download(file(19), m)
        #expect(m.stagedBlocklistUpdates[id]?.removed == 1 && m.blocklists[0].updateProblem == nil && posted.bodies.isEmpty)
        await download(file(3), m, after: 120)
        #expect(m.stagedBlocklistUpdates[id]?.removed == 17 && m.blocklists[0].updateProblem != nil && posted.bodies.count == 1)
        await download(file(19), m, after: 180)
        #expect(m.stagedBlocklistUpdates[id]?.removed == 1 && m.blocklists[0].updateProblem == nil)
    }

    @Test func itStillWaitsAfterARestart() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-shrunken-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let store = try Store(location: .file(folder.appendingPathComponent("engf.sqlite")))
        let before = list(file(20).entries)
        try await store.save(blocklist: before)
        let m = try model(before, store: store)
        await download(file(3), m)
        await m.flushPersistence(); await m.stop()

        let again = AppModel(store: store)
        again.watchesNetwork = false; again.loginItem = NoLoginItem()
        again.postNotification = { [posted] _, body, _ in posted.bodies.append(body) }
        again.settings.autoUpdateBlocklists = false
        await again.start()
        let i = try #require(again.blocklists.firstIndex { $0.id == before.id })
        #expect(again.blocklists[i].entries.count == 20 && again.blocklists[i].heldUpdateCount == 3)
        for _ in 0..<200 where again.stagedBlocklistUpdates[before.id] == nil { try await Task.sleep(for: .milliseconds(20)) }
        #expect(again.stagedBlocklistUpdates[before.id]?.removed == 17)
        again.apply(.success(file(3)), toListAt: i, at: Date())
        await again.stagedWork(before.id)
        #expect(posted.bodies.count == 1)
        await again.applyStagedUpdate(before.id, reviewed: try #require(again.stagedBlocklistUpdates[before.id]).receivedAt)
        #expect(again.blocklists[i].entries.count == 3)
        await again.stop()
    }

    @Test func lockedSettingsDoNotApproveIt() async throws {
        let m = try model(list(file(20).entries))
        let id = m.blocklists[0].id
        await download(file(3), m)
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        await approve(m)
        #expect(m.blocklists[0].entries.count == 20 && m.lastError?.title == "Settings are locked")
        #expect(m.stagedBlocklistUpdates[id] != nil && m.stagedStore.load(id) != nil, "it waits for whoever can unlock")
    }

    @Test func anImportedFileIsTheUsersOwn() async throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString).txt")
        defer { try? FileManager.default.removeItem(at: file) }
        let m = try model(list(BlocklistEntries()))
        try (0..<20).map { "ads\($0).example" }.joined(separator: "\n").write(to: file, atomically: true, encoding: .utf8)
        let imported = try await m.importBlocklist(url: file)
        try "ads0.example".write(to: file, atomically: true, encoding: .utf8)
        #expect(try await m.importBlocklist(url: file).entries.count == 1)
        #expect(m.blocklist(imported.id)?.updateProblem == nil && posted.bodies.isEmpty)
    }

    @Test func theFieldIsOptionalAndNoChangeOfTheSetup() throws {
        var held = list(file(20).entries)
        let old = try JSONEncoder().encode(held)
        #expect(!String(decoding: old, as: UTF8.self).contains("heldUpdateCount"))
        #expect(try JSONDecoder().decode(Blocklist.self, from: old).heldUpdateCount == nil)
        held.heldUpdateCount = 3
        #expect(try JSONDecoder().decode(Blocklist.self, from: JSONEncoder().encode(held)) == held)
        for nonsense in [Int.min, -1, Int.max] {
            held.heldUpdateCount = nonsense
            #expect(held.updateProblem == nil, "a backup file can hold any number")
        }
        held.heldUpdateCount = 3
        held.entries = file(5).entries
        #expect(held.updateProblem == nil, "the list was replaced by something as small")
    }

    @Test func onlyTheReviewedUpdateIsApplied() async throws {
        let m = try model(list(file(20).entries))
        m.updateSettings(by: .user) { $0.reviewBlocklistUpdates = true }
        let id = m.blocklists[0].id
        await download(file(21), m)
        let seen = try #require(await m.reviewStagedUpdate(id))
        #expect(seen.diff.added.count == 1 && seen.diff.removed.isEmpty)
        await download(file(3), m, after: 120)
        #expect(await m.applyStagedUpdate(id, reviewed: seen.receivedAt) == false)
        #expect(m.blocklists[0].entries.count == 20)
        let next = try #require(await m.reviewStagedUpdate(id))
        #expect(next.diff.removed.count == 17 && next.receivedAt != seen.receivedAt, "the new one still waits")
        m.apply(.success(file(22)), toListAt: 0, at: t0.addingTimeInterval(180))
        #expect(await m.applyStagedUpdate(id, reviewed: next.receivedAt) == false)
        await m.stagedWork(id)
        #expect(m.blocklists[0].entries.count == 20 && m.stagedBlocklistUpdates[id]?.added == 2)
    }

    @Test func aWholeDownloadDuringApprovalWins() async throws {
        let m = try model(list(file(20).entries))
        let id = m.blocklists[0].id
        await download(file(3), m)
        let seen = try #require(m.stagedBlocklistUpdates[id]).receivedAt
        let approval = Task { await m.applyStagedUpdate(id, reviewed: seen) }
        await Task.yield()
        m.apply(.success(file(21, etag: "\"new\"")), toListAt: 0, at: t0.addingTimeInterval(120))
        _ = await approval.value
        #expect(m.blocklists[0].entries.count == 21 && m.blocklists[0].etag == "\"new\"" && m.blocklists[0].updateProblem == nil)
    }

    @Test func withReviewOnAnApprovedListGetsItsValidatorsBack() async throws {
        let m = try model(list(file(20).entries))
        m.updateSettings(by: .user) { $0.reviewBlocklistUpdates = true }
        await download(file(3, etag: "\"small\""), m)
        await approve(m)
        #expect(m.blocklists[0].entries.count == 3 && m.blocklists[0].etag == nil)
        await download(file(3, etag: "\"small\""), m, after: 120)
        #expect(m.blocklists[0].etag == "\"small\"" && m.stagedBlocklistUpdates.isEmpty)
        await download(file(4, etag: "\"next\""), m, after: 180)
        #expect(m.blocklists[0].etag == "\"small\"", "not of a file that only waits")
    }

    @Test func aRestoredSetupStartsWithoutTheReason() async throws {
        let store = try Store(location: .memory)
        let before = list(file(20).entries)
        try await store.save(blocklist: before)
        let m = try model(before, store: store)
        await download(file(3), m)
        await m.flushPersistence()
        let backup = try SettingsBackup.decode(try await m.backupData())
        #expect(backup.blocklists.first?.heldUpdateCount == 3)
        try await m.restoreBackup(backup)
        #expect(m.stagedStore.pendingIDs().isEmpty)

        let again = try model(try #require(try await store.loadSnapshot().blocklists.first))
        #expect(again.blocklists[0].entries.count == 20 && again.blocklists[0].heldUpdateCount == nil)
        await download(file(3), again)
        #expect(posted.bodies.count == 2, "it is news to the restored setup")
    }

    @Test func aWaitingListIsNotOutdatedWhileItIsChecked() async throws {
        let m = try model(list(file(20).entries))
        await download(file(3), m)
        let names = { (days: Double) in m.auditPosture(now: self.t0.addingTimeInterval(days * 86_400)).staleBlocklistNames }
        #expect(names(1).isEmpty && names(15) == ["Ads"])
        m.holdStagedUpdate(m.blocklists[0].id)
        #expect(m.blocklists[0].updateProblem != nil && names(1).isEmpty)
        m.apply(.failure(BlocklistDownload.Failure.http(503)), toListAt: 0, at: t0.addingTimeInterval(120))
        #expect(names(1) == ["Ads"])
    }

    @Test func subscribingAgainSaysThatTheUpdateWaits() async throws {
        let m = try model(list(file(20).entries))
        let known = m.blocklists[0], url = try #require(known.remoteURL)
        let cut = file(3)
        m.fetchBlocklist = { _, _, _, _ in cut }
        var said: [String] = []
        do { _ = try await m.subscribeToBlocklist(url: url) } catch { said.append(error.localizedDescription) }
        m.blocklists = []
        m.fetchBlocklist = { [weak m] _, _, _, _ in
            await MainActor.run { m?.blocklists = [known] }
            return cut
        }
        do { _ = try await m.subscribeToBlocklist(url: url) } catch { said.append(error.localizedDescription) }
        #expect(said.count == 2 && Set(said).count == 1 && said.first?.contains("3 entries instead of 20") == true)
        #expect(m.blocklists.count == 1 && m.blocklists[0].entries.count == 20)
    }

    @Test func engfctlAndShortcutsSayWhy() async throws {
        let m = try model(list(file(20).entries))
        let cut = file(3)
        m.fetchBlocklist = { _, _, _, _ in cut }
        #expect(try await m.shortcutUpdateBlocklists(nil).first?.contains("3 entries instead of 20") == true)
        m.updateSettings { $0.commandLineMayChange = true }
        for line in [["blocklist", "update"], ["blocklist", "list"]] {
            let answer = await m.handleControl(try #require(ControlRequest(arguments: line)))
            #expect(answer.ok && answer.output.contains("3 entries instead of 20"), "\(line): \(answer.output)")
        }
        #expect(m.blocklists[0].entries.count == 20)
        let whole = file(20)
        m.fetchBlocklist = { _, _, _, _ in whole }
        #expect(try await m.shortcutUpdateBlocklists(nil) == ["Ads: 20 entries"])
    }
}
