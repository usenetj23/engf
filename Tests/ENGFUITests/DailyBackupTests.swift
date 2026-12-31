import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Daily backup") struct DailyBackupTests {
    @Test func writesOneCopyADayAndKeepsSeven() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let model = AppModel(store: try Store(location: .file(folder.appendingPathComponent("test.sqlite"))))
        await model.load()
        let start = Date(timeIntervalSince1970: 1_800_000_000)

        for day in 0 ..< 9 {
            model.keepDailyBackupIfDue(now: start.addingTimeInterval(Double(day) * 86_400))
            await model.dailyBackupTask?.value
        }
        let backups = try #require(model.dailyBackupsFolder)
        let names = try FileManager.default.contentsOfDirectory(atPath: backups.path).filter { $0.hasPrefix("eNGF Backup ") }.sorted()
        #expect(FileManager.default.fileExists(atPath: backups.appendingPathComponent("before-0.6.0.sqlite").path), "the copy before the first write stays")
        #expect(names.count == AppModel.dailyBackupsKept)
        let newest = try Data(contentsOf: backups.appendingPathComponent(try #require(names.last)))
        #expect(try SettingsBackup.decode(newest).groups.isEmpty == false)
    }

    @Test func writesNothingWhenTurnedOff() async throws {
        let model = AppModel(store: try Store(location: .memory))
        model.updateSettings { $0.keepDailyBackups = false }
        model.keepDailyBackupIfDue(now: Date())
        #expect(model.dailyBackupTask == nil)
    }
}
