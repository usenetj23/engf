import Foundation
import Testing
@testable import ENGFCore

@Suite("Configuration versions") struct ConfigurationVersionTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func backup(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [],
                        settings: AppSettings = AppSettings(), values: [String: String] = [:]) -> SettingsBackup {
        SettingsBackup(createdAt: t0, groups: groups, rules: rules, appGroups: [], profiles: [], blocklists: blocklists,
                       settings: settings, values: values)
    }

    private func folder() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("engf-versions-\(UUID().uuidString)")
    }

    private func feed(_ entries: [String]) -> Blocklist {
        Blocklist(name: "Feed", summary: "", source: .remote(url: URL(string: "https://example.com/list.txt")!),
                  entries: entries.compactMap(BlocklistEntry.init), updatedAt: t0, sortOrder: 0)
    }


    @Test func aBurstIsDueAQuietPeriodAfterItsLastChange() {
        var debouncer = ConfigurationVersionDebouncer()
        #expect(debouncer.deadline == nil)
        debouncer.note(at: t0)
        debouncer.note(at: t0.addingTimeInterval(4))
        #expect(!debouncer.isDue(at: t0.addingTimeInterval(8)))
        #expect(debouncer.take(at: t0.addingTimeInterval(8)) == nil)
        let burst = debouncer.take(at: t0.addingTimeInterval(9))
        #expect(burst?.first == t0)
        #expect(burst?.last == t0.addingTimeInterval(4))
        #expect(burst?.sources == [.app])
        #expect(!debouncer.isPending)
    }

    @Test func aSteadyStreamIsSavedAtTheLatestAfterTheLongestWait() {
        var debouncer = ConfigurationVersionDebouncer()
        for second in stride(from: 0.0, through: 70, by: 2) { debouncer.note(at: t0.addingTimeInterval(second)) }
        #expect(debouncer.deadline == t0.addingTimeInterval(ConfigurationVersionDebouncer.longest))
        #expect(debouncer.isDue(at: t0.addingTimeInterval(60)))
    }

    @Test func tagsNameWhoMadeTheChangesOfTheirBurst() {
        var debouncer = ConfigurationVersionDebouncer()
        debouncer.tag(.shortcuts, note: "Shortcut old", at: t0.addingTimeInterval(-30))
        debouncer.tag(.commandLine, note: "engfctl rules add", at: t0.addingTimeInterval(-1))
        debouncer.note(at: t0)
        debouncer.tag(.commandLine, note: "engfctl rules add", at: t0.addingTimeInterval(1))
        debouncer.tag(.sync, at: t0.addingTimeInterval(2))
        let burst = debouncer.flush()
        #expect(burst?.sources == [.commandLine, .sync])
        #expect(burst?.notes == ["engfctl rules add"])
        #expect(debouncer.flush() == nil)
    }


    @Test func retentionKeepsTheNewestByCountAndAgeButNeverTheKeptOnes() {
        let day = 86_400.0
        let headers = (0..<6).map { n in
            ConfigurationSnapshot.Header(id: UUID(), name: "V\(n)", createdAt: t0.addingTimeInterval(-Double(n) * 10 * day), source: [.app])
        }
        let retention = ConfigurationRetention(count: 5, maxAge: 25 * day, minimumKept: 2)
        let expired = retention.expired(headers, now: t0, keeping: [headers[4].id])
        #expect(expired == [headers[3].id, headers[5].id])
        #expect(ConfigurationRetention(count: 2).expired(headers, now: t0, keeping: [headers[0].id]) == headers.dropFirst(3).map(\.id))
        let late = retention.expired(headers, now: t0.addingTimeInterval(365 * day))
        #expect(late == headers.dropFirst(2).map(\.id))
    }

    @Test func savingAVersionPrunesAndKeepsSnapshotsApart() throws {
        let place = folder()
        defer { try? FileManager.default.removeItem(at: place) }
        let versions = ConfigurationVersions.library(folder: place, retention: ConfigurationRetention(count: 1))
        let snapshots = ConfigurationSnapshots(folder: place)
        try snapshots.save(name: "Mine", backup: backup(), now: t0)
        var ids: [UUID] = []
        for n in 1...3 {
            let version = ConfigurationVersions.version(of: backup(), sources: [.app], note: nil, now: t0.addingTimeInterval(Double(n)))
            try versions.write(version, now: t0.addingTimeInterval(Double(n)), keeping: ids.first.map { [$0] } ?? [])
            ids.append(version.id)
        }
        #expect(Set(versions.list().map(\.id)) == [ids[0], ids[2]])
        #expect(snapshots.list().map(\.name) == ["Mine"])
        #expect(versions.list().allSatisfy { $0.isAutomatic })
    }


    @Test func versionsLeaveFeedEntriesOutAndFillThemBackWhenUnchanged() throws {
        let list = feed(["a.example", "b.example"])
        let saved = ConfigurationVersions.version(of: backup(blocklists: [list]), sources: [.quit], note: "  ", now: t0)
        #expect(saved.backup.blocklists[0].entries.isEmpty)
        #expect(saved.note == nil)
        #expect(saved.omittedEntries?[list.id] == ConfigurationFingerprint.entryDigest(list.entries))
        #expect(ConfigurationFingerprint.of(saved) == ConfigurationFingerprint.of(backup(blocklists: [list])))

        let same = ConfigurationVersions.filled(saved, from: backup(blocklists: [list]))
        #expect(same.blocklists[0].entries.map(\.value) == ["a.example", "b.example"])

        var changed = list
        changed.entries = []
        changed.checkedAt = t0
        let other = ConfigurationVersions.filled(saved, from: backup(blocklists: [changed]))
        #expect(other.blocklists[0].entries.isEmpty)
        #expect(other.blocklists[0].checkedAt == nil)
    }


    @Test func fingerprintIgnoresStatisticsOrderAndSecretsButNotEdits() {
        let group = RuleGroup(name: "Mine")
        let first = Rule(name: "A", action: .deny, condition: RuleCondition(), groupID: group.id)
        let second = Rule(name: "B", action: .allow, condition: RuleCondition(), groupID: group.id)
        let base = ConfigurationFingerprint.of(backup(rules: [first, second], groups: [group]))

        var counted = first
        counted.matchCount = 40
        counted.lastMatchedAt = t0
        var settings = AppSettings()
        settings.reportLastRun = t0
        settings.alertsClearedAt = t0
        #expect(ConfigurationFingerprint.of(backup(rules: [second, counted], groups: [group], settings: settings)) == base)

        var edited = first
        edited.action = .allow
        #expect(ConfigurationFingerprint.of(backup(rules: [edited, second], groups: [group])) != base)
        #expect(ConfigurationFingerprint.of(backup(rules: [first, second], groups: [group], values: [StoreKey.lockdown: "1"])) != base)
    }


    private func sealed(_ setup: SettingsBackup, build: String = "1") throws -> (ConfigurationSeal, Data) {
        let version = ConfigurationVersions.version(of: setup, sources: [.quit], note: nil, now: t0)
        let data = try ConfigurationSnapshots.encoder.encode(version)
        return (ConfigurationSeal(versionID: version.id, fileDigest: ConfigurationWatch.digest(of: data), savedAt: t0, build: build), data)
    }

    @Test func withoutARecordThereIsNothingToCompare() {
        #expect(ClosedChangeCheck.evaluate(seal: nil, versionData: nil, current: backup(), build: "1").outcome == .noRecord)
    }

    @Test func theSameSetupAtLaunchIsNoFinding() throws {
        let setup = backup(blocklists: [feed(["a.example"])], values: [StoreKey.mode: "ask"])
        let (seal, data) = try sealed(setup)
        let result = ClosedChangeCheck.evaluate(seal: seal, versionData: data, current: setup, build: "1")
        #expect(result.outcome == .same)
        #expect(result.version?.id == seal.versionID)
        #expect(ConfigurationSeal.decode(seal.encoded) == seal)
    }

    @Test func aChangeWhileClosedIsNamed() throws {
        let group = RuleGroup(name: "Mine")
        let rule = Rule(name: "Block tracker", action: .deny, condition: RuleCondition(), groupID: group.id)
        let atQuit = backup(rules: [rule], groups: [group], values: [StoreKey.lockdown: "1"])
        let (seal, data) = try sealed(atQuit, build: "1")
        var settings = AppSettings()
        settings.settingsEditingProtected.toggle()
        let now = backup(rules: [], groups: [group], settings: settings, values: [StoreKey.lockdown: ""])

        let result = ClosedChangeCheck.evaluate(seal: seal, versionData: data, current: now, build: "2")
        guard case .changed(let summary) = result.outcome else { Issue.record("expected a change"); return }
        #expect(summary.diff.sections.map(\.title) == ["Rules"])
        #expect(summary.diff.sections[0].changes.first?.kind == .added)
        #expect(summary.settings == ["settingsEditingProtected"])
        #expect(summary.protection == ["Lockdown"])
        #expect(summary.updated)
        #expect(summary.text == "Rules (1), Settings (1), Lockdown")
        #expect(summary.detail.contains("added Block tracker"))
    }

    @Test func aMissingOrChangedVersionFileIsReported() throws {
        let setup = backup()
        let (seal, data) = try sealed(setup)
        #expect(ClosedChangeCheck.evaluate(seal: seal, versionData: nil, current: setup, build: "1").outcome == .recordDamaged)
        var edited = data
        edited.append(0x20)
        #expect(ClosedChangeCheck.evaluate(seal: seal, versionData: edited, current: setup, build: "1").outcome == .recordDamaged)
    }


    @Test func dailyDigestCountsAutomaticVersionsPerDay() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let day = calendar.startOfDay(for: t0)
        let headers = [
            ConfigurationSnapshot.Header(id: UUID(), name: "", createdAt: day.addingTimeInterval(3_600), source: [.app]),
            ConfigurationSnapshot.Header(id: UUID(), name: "", createdAt: day.addingTimeInterval(7_200), source: [.commandLine]),
            ConfigurationSnapshot.Header(id: UUID(), name: "Mine", createdAt: day.addingTimeInterval(7_300)),
            ConfigurationSnapshot.Header(id: UUID(), name: "", createdAt: day.addingTimeInterval(90_000), source: [.quit]),
        ]
        let digest = ConfigurationVersions.dailyDigest(headers, in: DateInterval(start: day, duration: 2 * 86_400), calendar: calendar)
        #expect(digest.map(\.versions) == [2, 1])
        #expect(digest.first?.sources == [.app, .commandLine])
        #expect(ConfigurationSource.titles(digest[0].sources) == "eNGF, Command line")
    }
}
