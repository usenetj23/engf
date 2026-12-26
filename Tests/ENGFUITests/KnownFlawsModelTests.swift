import AppKit
import Foundation
import SwiftUI
import Synchronization
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Known flaws in the model") struct KnownFlawsModelTests {
    private static let day = Date(timeIntervalSince1970: 1_798_156_800)
    private static let curl = Data(#"[{"aliases":["CVE-2014-0160"],"summary":"Old one","database_specific":{"affects":"AFFECTS","severity":"High"},"affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"8.0.0"},{"fixed":"8.24.0"}]}]}]}]"#.utf8)
    private let app = AppIdentity(name: "curl", path: "/opt/homebrew/Cellar/curl/8.23.0/bin/curl", signing: CodeSigning(kind: .unsigned))

    private func lists(affects: String = "both") throws -> FlawLists {
        var lists = FlawLists()
        let body = Data(String(decoding: Self.curl, as: UTF8.self).replacingOccurrences(of: "AFFECTS", with: affects).utf8)
        lists.record(.curl, .success((try #require(try FlawFeed.curl.kept(of: body)), .init(etag: "1"))), at: Self.day)
        lists.record(.exploited, .success((try #require(try FlawFeed.exploited.kept(of: Data(#"{"vulnerabilities":[{"cveID":"CVE-2014-0160"}]}"#.utf8))), .init())), at: Self.day)
        return lists
    }

    private func model() throws -> AppModel {
        let model = AppModel(store: try Store(location: .memory))
        model.clock = { Self.day }
        model.isLoaded = true
        return model
    }

    private func wait(_ condition: @MainActor () -> Bool) async throws {
        for _ in 0..<500 where !condition() { try await Task.sleep(for: .milliseconds(10)) }
        #expect(condition())
    }

    @Test func downloadsNothingUntilTurnedOn() async throws {
        let model = try model(), asked = Mutex<[FlawFeed]>([])
        model.fetchFlawList = { feed, _ in asked.withLock { $0.append(feed) }; throw URLError(.notConnectedToInternet) }
        model.refreshFlawListsIfDue()
        model.updateFlawLists()
        #expect(!model.isRefreshingFlawLists)
        model.updateSettings(by: .user) { $0.checksKnownFlaws = true }
        try await wait { !model.isRefreshingFlawLists }
        #expect(asked.withLock { $0 } == FlawFeed.allCases, "always every list, whatever runs here")
        #expect(model.flawLists.isEmpty && model.flawLists.failures.count == FlawFeed.allCases.count)
    }

    @Test func theVersionShowsWithoutListsAndTheFlawsWithThem() async throws {
        let model = try model()
        model.flawLists = try lists()
        #expect(await model.knownFlaws(of: app) == ProgramFlaws(program: ProgramVersion(product: .curl, version: "8.23.0", installer: .homebrew, package: "curl")))
        model.settings.checksKnownFlaws = true
        let found = try #require(await model.knownFlaws(of: app))
        #expect(found.note == "curl 8.23.0: 1 flaw used in attacks, 1 known flaw" && found.updateCommand == "brew upgrade curl")
    }

    @Test func watchesOnlyProgramsWithAnExploitedFlawThatSurelyApplies() async throws {
        let model = try model()
        model.fetchFlawList = { _, _ in throw URLError(.notConnectedToInternet) }
        model.ledger.registerApp(app)
        model.flawLists = try lists()
        model.settings.checksKnownFlaws = true
        model.refreshNewServerWatches()
        #expect(model.newServerWatches.isEmpty, "off by default")
        model.settings.asksNewServersOfFlawed = true
        try await wait { !model.newServerWatches.isEmpty }
        #expect(model.newServerWatches.map(\.path) == [app.path] && model.engineConfiguration.isNewServer(["a.example"], of: app))
        model.settings.asksNewServersOfFlawed = false
        #expect(model.newServerWatches.isEmpty)
        model.flawLists = try lists(affects: "lib")
        model.settings.asksNewServersOfFlawed = true
        try await Task.sleep(for: .milliseconds(200))
        #expect(model.newServerWatches.isEmpty, "a flaw that may apply asks nothing")
    }

    @Test func listsAreKeptAndRestored() async throws {
        let store = try Store(location: .memory), model = AppModel(store: store)
        let kept = try #require(try lists()[.curl]?.kept)
        model.applyFlawLists([(.curl, .success((kept, .init(etag: "1"))))], at: Self.day)
        try await wait { model.flawLists[.curl]?.kept == kept }
        for _ in 0..<200 { if try await store.setting(StoreKey.flawLists) != nil { break }; try await Task.sleep(for: .milliseconds(10)) }
        let raw = try #require(try await store.setting(StoreKey.flawLists))
        #expect(try JSONDecoder().decode(FlawLists.self, from: Data(raw.utf8)) == model.flawLists)
    }

    @Test func aLaunchKeepsTheListsAndWatchesAtOnce() async throws {
        let store = try Store(location: .memory), asked = Mutex(0)
        var settings = AppSettings()
        (settings.checksKnownFlaws, settings.asksNewServersOfFlawed) = (true, true)
        var kept = FlawLists()
        for feed in FlawFeed.allCases { kept.record(feed, .success((try #require(try lists()[feed == .curl ? .curl : .exploited]?.kept), .init())), at: Date()) }
        try await store.setSetting(StoreKey.appSettings, String(decoding: JSONEncoder().encode(settings), as: UTF8.self))
        try await store.setSetting(StoreKey.flawLists, String(decoding: JSONEncoder().encode(kept), as: UTF8.self))
        try await store.saveApps([app])
        let model = AppModel(store: store)
        model.fetchFlawList = { _, _ in asked.withLock { $0 += 1 }; throw URLError(.notConnectedToInternet) }
        await model.load()
        #expect(model.flawLists == kept)
        #expect(model.newServerWatches.map(\.path) == [app.path])
        try await Task.sleep(for: .milliseconds(100))
        #expect(asked.withLock { $0 } == 0 && !model.isRefreshingFlawLists)
    }

    @Test func turningItOffStopsTheDownloads() async throws {
        let model = try model(), asked = Mutex(0)
        model.fetchFlawList = { _, _ in
            asked.withLock { $0 += 1 }
            try await Task.sleep(for: .milliseconds(100))
            throw URLError(.notConnectedToInternet)
        }
        model.settings.checksKnownFlaws = true
        try await wait { asked.withLock { $0 } == 1 }
        model.settings.checksKnownFlaws = false
        try await wait { !model.isRefreshingFlawLists }
        #expect(asked.withLock { $0 } == 1)
    }

    @Test func offersACommandOnlyWhenThereIsSomethingNewer() {
        let program = ProgramVersion(product: .python, version: "3.9.25", installer: .homebrew, package: "python@3.9")
        let ended = FlawReport.Branch(name: "3.9", latest: "3.9.25", hasEnded: true)
        #expect(ProgramFlaws(program: program, report: FlawReport(hasList: true, branch: ended)).updateCommand == nil)
        #expect(ProgramFlaws(program: program, report: FlawReport(hasList: true, isBehind: true, branch: ended)).updateCommand == "brew upgrade python@3.9")
    }

    @Test func knownFlawsSnapshot() async throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let model = try model()
        model.fetchFlawList = { _, _ in throw URLError(.notConnectedToInternet) }
        model.flawLists = try lists()
        model.settings.checksKnownFlaws = true
        let flaws = try #require(await model.knownFlaws(of: app))
        for (appearance, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            let card = SectionCard("Version", symbol: "ladybug.fill") { VStack(alignment: .leading, spacing: Theme.Spacing.s) { ProgramFlawsRows(flaws: flaws) } }
            try SnapshotTests.renderFitting(card.padding().frame(width: 340).environment(model), appearance: appearance,
                                            to: URL(fileURLWithPath: dir).appendingPathComponent("known-flaws-\(name).png"))
        }
    }
}
