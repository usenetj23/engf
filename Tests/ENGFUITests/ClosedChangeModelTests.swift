import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Changes while closed") struct ClosedChangeModelTests {
    private let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
    private let seals = InMemoryFeedCredentialStore()

    private func launch() async throws -> AppModel {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let model = AppModel(store: try Store(location: .file(folder.appendingPathComponent("test.sqlite"))))
        model.configurationSealStore = seals
        await model.load()
        for task in model.tasks { await task.value }
        return model
    }

    @Test func anUnchangedSetupRaisesNothing() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let first = try await launch()
        await first.sealConfiguration(source: .quit)
        #expect(ConfigurationSeal.decode(seals.apiKey(for: ConfigurationSeal.account)) != nil)
        #expect(first.configurationVersions.count == 1)

        let second = try await launch()
        #expect(second.closedChangeAlert == nil)
    }

    @Test func aChangeWhileClosedIsFoundAndRolledBack() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let first = try await launch()
        await first.sealConfiguration(source: .quit)
        let outside = try Store(location: .file(folder.appendingPathComponent("test.sqlite")))
        try await outside.setSetting(StoreKey.lockdown, "1")

        let second = try await launch()
        let alert = try #require(second.closedChangeAlert)
        #expect(alert.kind == .changedWhileClosed)
        #expect(alert.message.contains("Lockdown"))
        #expect(second.closedChangeVersionID != nil)

        await second.sealConfiguration(source: .quit)
        let third = try await launch()
        #expect(third.closedChangeAlert != nil)

        try await third.rollBackClosedChange()
        #expect(third.persistenceClosed)
        #expect(third.closedChangeAlert == nil)
        #expect(try await outside.setting(StoreKey.lockdown) == "")

        let fourth = try await launch()
        #expect(fourth.closedChangeAlert == nil)
        #expect(fourth.lockdown == false)
    }

    @Test func aLockedAppNeitherAcknowledgesNorRollsBack() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let first = try await launch()
        await first.sealConfiguration(source: .quit)
        let outside = try Store(location: .file(folder.appendingPathComponent("test.sqlite")))
        try await outside.setSetting(StoreKey.lockdown, "1")

        let second = try await launch()
        second.updateSettings { $0.settingsEditingProtected = true }
        second.lockSettings()
        await second.acknowledgeClosedChange()
        try await second.rollBackClosedChange()
        #expect(second.closedChangeAlert != nil)
        #expect(!second.persistenceClosed)

        second.unlockSettings()
        await second.acknowledgeClosedChange()
        #expect(second.closedChangeAlert == nil)
        let third = try await launch()
        #expect(third.closedChangeAlert == nil)
    }

    @Test func changesAreSavedAsOneVersionAfterTheBurst() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let model = try await launch()
        model.tagVersion(.commandLine, note: "engfctl rules add")
        let saved = await model.saveVersion(sources: [.commandLine], note: "engfctl rules add")
        #expect(saved != nil)
        let again = await model.saveVersion(sources: [.app], note: nil)
        #expect(again?.id == saved?.id)
        #expect(model.configurationVersions.map(\.source) == [[.commandLine]])
        #expect(model.configurationVersions.first?.note == "engfctl rules add")
    }

    @Test func aDamagedVersionIsNotTakenForAGoodCopy() async throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let first = try await launch()
        let saved = try #require(await first.saveVersion(sources: [.app], note: nil))
        let files = try #require(FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil)).compactMap { $0 as? URL }
        let file = try #require(files.first { $0.lastPathComponent.contains(saved.id.uuidString) })
        let text = String(decoding: saved.data, as: UTF8.self)
        try Data(text.replacing(#""backup":{"#, with: #""backup":{"x":tru,"#, maxReplacements: 1).utf8).write(to: file)

        let second = try await launch()
        let again = try #require(await second.saveVersion(sources: [.app], note: nil))
        #expect(second.configurationVersions.contains { $0.id == saved.id && $0.fingerprint != nil }, "it is listed")
        #expect(again.id != saved.id && (try? ConfigurationSnapshots.decode(again.data)) != nil)
    }
}
