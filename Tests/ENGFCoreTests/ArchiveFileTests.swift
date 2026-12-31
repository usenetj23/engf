import Foundation
import Testing
@testable import ENGFCore

@Suite struct ArchiveFileTests {
    private static let when = Date(timeIntervalSince1970: 1_800_000_000)

    private static func bare(_ settings: AppSettings) -> AppSettings {
        var settings = settings
        settings.replaceSecrets { _, _ in "" }
        return settings
    }

    private static func backup(_ setup: RandomSetup) throws -> SettingsBackup {
        func some<T: Codable & Equatable>(_ type: T.Type, where isGood: (T) -> Bool = { _ in true }) throws -> [T] { try (0..<4).map { _ in try setup.item(type) }.filter(isGood) }
        let groups = try some(RuleGroup.self) + [setup.item(RuleGroup.self)]
        var rules = try some(Rule.self) { RuleValidator.validate($0).isEmpty }
        for index in rules.indices { rules[index].groupID = groups[index].id }
        return try SettingsBackup(createdAt: when, groups: groups, rules: rules, appGroups: some(AppGroup.self), profiles: some(Profile.self),
                                  blocklists: some(Blocklist.self), settings: bare(setup.item(AppSettings.self)), values: [setup.text(): setup.text(), StoreKey.mode: "ask"])
    }

    private static func old(_ value: some Encodable) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(value)
    }

    private static func same(_ value: some Encodable) throws -> String { try SavedFormTests.inOrder(old(value)) }

    private static func oldRules(_ archive: RulesArchive) throws -> Data {
        let writer = JSONEncoder()
        writer.outputFormatting = [.prettyPrinted, .sortedKeys]
        writer.dateEncodingStrategy = .iso8601
        return try writer.encode(archive)
    }

    private static func read<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return try decoder.decode(type, from: data)
    }

    @Test func aBackupHasTheBytesItHad() throws {
        for seed in 0..<150 {
            let backup = try Self.backup(RandomSetup(seed: UInt64(seed)))
            let (before, now) = try (Self.old(backup), backup.encoded())
            #expect(try SavedFormTests.inOrder(before) == SavedFormTests.inOrder(now), "seed \(seed)")
            #expect(try Self.same(SettingsBackup.decode(before)) == Self.same(Self.read(SettingsBackup.self, now)), "seed \(seed)")
        }
    }

    @Test func aSnapshotAndABackupWithKeysHaveThemToo() throws {
        for seed in 0..<40 {
            let setup = RandomSetup(seed: UInt64(seed)), backup = try Self.backup(setup)
            let version = ConfigurationVersions.version(of: backup, sources: [.app, .quit], note: "é/\n", now: Self.when)
            let bytes = try ArchiveFile(version).written
            #expect(try Self.same(version) == SavedFormTests.inOrder(bytes), "seed \(seed)")
            #expect(try Self.same(ConfigurationSnapshots.decode(Self.old(version))) == Self.same(Self.read(ConfigurationSnapshot.self, bytes)))
            #expect(ArchiveFile.header(bytes) == version.header)
            #expect(ConfigurationFingerprint.of(version) == version.fingerprint && version.fingerprint == ConfigurationFingerprint.of(backup))
            var keyed = KeyedBackup(backup: backup, feedKeys: [setup.id(): "feed"], aiKeys: [setup.id(): "ai"])
            keyed.backup.settings.shodanAPIKey = "KEY"
            let file = try ArchiveFile(keyed)
            #expect(try Self.same(keyed) == SavedFormTests.inOrder(file.written))
            #expect(!String(decoding: try keyed.backup.encoded(), as: UTF8.self).contains("KEY"))
        }
    }

    @Test func aRulesFileHasTheBytesItHad() throws {
        for seed in 0..<300 {
            let setup = RandomSetup(seed: UInt64(seed)), backup = try Self.backup(setup)
            var archive = RulesArchive(exportedAt: Self.when, groups: backup.groups, rules: backup.rules, appGroups: backup.appGroups,
                                       separators: [.init(id: setup.id(), name: setup.text(), color: .red, members: [setup.id()], groups: [], excluded: [], isBelow: true,
                                                          isOff: seed % 3 == 0, automatic: seed % 2 == 0 ? setup.text() : nil)],
                                       order: seed % 5 == 0 ? [setup.id()] : nil, listNames: [setup.text(): setup.text()])
            archive.deletedRules = [.init(id: setup.id(), at: Self.when)]
            if seed % 4 == 0 { archive.profiles = backup.profiles; archive.settings = backup.settings }
            func whole(_ date: Date) -> Date { Date(timeIntervalSince1970: date.timeIntervalSince1970.rounded(.down)) }
            for index in archive.rules.indices { archive.rules[index].createdAt = whole(archive.rules[index].createdAt) }
            let bytes = try archive.encoded()
            let new = try RulesArchive.decode(bytes)
            archive.version = new.version
            let old = try Self.oldRules(archive)
            #expect(archive.settings != nil || bytes == old, "seed \(seed)")
            let reader = JSONDecoder()
            reader.dateDecodingStrategy = .iso8601
            var swift = try reader.decode(RulesArchive.self, from: bytes)
            for index in swift.rules.indices { swift.rules[index].sectionScheduleID = nil }
            #expect(swift == new, "seed \(seed)")
            #expect(try RulesArchive.decode(Self.oldRules(archive)) == new)
        }
    }

    @Test(arguments: PublishedStoreTests.versions) func thePublishedBackupsGoOn(_ version: String) throws {
        let data = try PublishedStoreTests.text(version, "backup.json")
        let backup = try SettingsBackup.decode(data)
        #expect(try Self.same(backup) == Self.same(Self.read(SettingsBackup.self, data)))
        #expect(backup.blocklists.contains { !$0.entries.isEmpty })
        #expect(try Self.same(SettingsBackup.decode(backup.encoded())) == Self.same(backup))
    }

    @Test func theDigestOfAListIsTheOneItWas() {
        for texts in [[], ["b.example", "a.example"], ["10.0.0.0/8", "https://a.example/ż", "https://a.example/z", "*.x.example"]] {
            let entries = BlocklistEntries(texts.compactMap(BlocklistEntry.init))
            #expect(ArchiveFile.digest(of: entries) == ConfigurationWatch.digest(of: Data(entries.map(\.value).sorted().joined(separator: "\n").utf8)))
        }
    }

    @Test func aFileThatIsNotWholeIsTold() throws {
        #expect(throws: SettingsBackup.ReadError.tooLarge) { try SettingsBackup.decode(Data(count: SettingsBackup.maxBytes + 1)) }
        #expect(throws: SettingsBackup.ReadError.invalid("it could not be read")) { try SettingsBackup.decode(Data("{}".utf8)) }
        for broken in [Data(), Data("{}".utf8)] {
            #expect { try RulesArchive.decode(broken) } throws: { error in
                guard case RulesArchive.ImportError.invalid(let reason) = error else { return false }
                return reason.contains("DecodingError")
            }
        }
        let backup = try Self.backup(RandomSetup(seed: 1))
        var none = backup
        none.groups = []
        #expect(throws: SettingsBackup.ReadError.invalid("it holds no rule group")) { try SettingsBackup.decode(none.encoded()) }
        var newer = backup
        newer.version = 2
        #expect(throws: SettingsBackup.ReadError.newer) { try SettingsBackup.decode(newer.encoded()) }
        #expect(throws: SettingsBackup.ReadError.newer) { try ConfigurationSnapshots.decode(ArchiveFile(ConfigurationSnapshot(name: "", backup: newer)).written) }
        let data = try backup.encoded()
        #expect(throws: (any Error).self) { try SettingsBackup.decode(data.dropLast()) }
    }

    @Test func aSyncFileIsWrittenAgainOnlyForAChange() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sync-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        var archive = RulesArchive(exportedAt: Self.when, groups: [RuleGroup(name: "G")], rules: [])
        let first = try archive.encoded()
        try RuleSync.write(first, to: file)
        archive.exportedAt = Self.when.addingTimeInterval(9)
        try RuleSync.write(archive.encoded(), to: file)
        #expect(try Data(contentsOf: file) == first)
        archive.appVersion = "1"
        try RuleSync.write(archive.encoded(), to: file)
        #expect(try Data(contentsOf: file) == archive.encoded())
    }

    @Test func theAuditLogGoesOn() throws {
        struct Entry: Codable { var sequence: Int, time: Int, event: String, detail: String, previous: String, hash: String }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        var expected = "", previous = String(repeating: "0", count: 64)
        let log = AuditLog(url: url)
        for (index, text) in RandomSetup.texts.enumerated() {
            var entry = Entry(sequence: index + 1, time: 1_800_000_000 + index, event: text, detail: "\(index) \(text)", previous: previous, hash: "")
            entry.hash = ConfigurationWatch.digest(of: try encoder.encode(entry))
            previous = entry.hash
            expected += String(decoding: try encoder.encode(entry), as: UTF8.self) + "\n"
            log.append(text, "\(index) \(text)", at: Self.when.addingTimeInterval(Double(index)))
        }
        #expect(log.verify() == .intact(entries: RandomSetup.texts.count))
        #expect(try String(contentsOf: url, encoding: .utf8) == expected)
        #expect(log.entries(limit: 100).map(\.event) == RandomSetup.texts.reversed())
        try Data(expected.replacingOccurrences(of: "\"detail\":\"3 ", with: "\"detail\":\"4 ").utf8).write(to: url)
        #expect(log.verify() == .broken(atEntry: 4))
        try Data((expected + "{}\n").utf8).write(to: url)
        #expect(log.verify() == .broken(atEntry: RandomSetup.texts.count + 1))
    }
}
