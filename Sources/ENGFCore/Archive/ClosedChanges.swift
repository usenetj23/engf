import Foundation

public struct ConfigurationSeal: Sendable, Codable, Equatable {
    public static let account = UUID(uuidString: "6E47F5A1-0C1D-4C55-9E7B-2D3A1F00C0DE")!

    public var versionID: UUID
    public var fileDigest: String
    public var savedAt: Date
    public var build: String

    public init(versionID: UUID, fileDigest: String, savedAt: Date, build: String) {
        self.versionID = versionID; self.fileDigest = fileDigest; self.savedAt = savedAt; self.build = build
    }

    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    public var encoded: String {
        String(decoding: (try? Self.encoder.encode(self)) ?? Data(), as: UTF8.self)
    }

    public static func decode(_ text: String?) -> ConfigurationSeal? {
        guard let text, text.utf8.count < 4_096 else { return nil }
        return try? ArchiveFile.decoder.decode(ConfigurationSeal.self, from: Data(text.utf8))
    }
}

public enum ClosedChangeCheck {
    public enum Outcome: Sendable, Equatable {
        case noRecord
        case same
        case changed(ClosedChangeSummary)
        case recordDamaged
    }

    public static func evaluate(seal: ConfigurationSeal?, versionData: Data?, current: SettingsBackup, build: String)
        -> (outcome: Outcome, version: ConfigurationSnapshot?) {
        guard let seal else { return (.noRecord, nil) }
        guard let versionData, ConfigurationWatch.digest(of: versionData) == seal.fileDigest,
              let version = try? ConfigurationSnapshots.decode(versionData), version.id == seal.versionID else {
            return (.recordDamaged, nil)
        }
        let now = ConfigurationFingerprint.of(current)
        guard now == nil || ConfigurationFingerprint.of(version) != now else { return (.same, version) }
        let atQuit = ConfigurationVersions.filled(version, from: current)
        return (.changed(ClosedChangeSummary.between(atQuit, current, updated: seal.build != build)), version)
    }
}

public struct ClosedChangeSummary: Sendable, Equatable {
    public var diff: ConfigurationDiff
    public var settings: [String]
    public var protection: [String]
    public var values: [String]
    public var updated: Bool

    static let protectionTitles = [StoreKey.mode: stored("Filter mode"), StoreKey.filterEnabled: stored("Filter on or off"),
                                   StoreKey.monitorOnly: stored("Monitoring only"), StoreKey.lockdown: stored("Lockdown")]
    static let diffedKeys: Set<String> = [StoreKey.hostGroups, StoreKey.portGroups, StoreKey.schedules]

    public static func between(_ atQuit: SettingsBackup, _ now: SettingsBackup, updated: Bool) -> ClosedChangeSummary {
        let protection = ConfigurationFingerprint.protectionKeys.filter { atQuit.values[$0] != now.values[$0] }
            .compactMap { protectionTitles[$0] }
        let skipped = diffedKeys.union(ConfigurationFingerprint.protectionKeys)
        let values = Set(atQuit.values.keys).union(now.values.keys).subtracting(skipped)
            .filter { atQuit.values[$0] != now.values[$0] }.sorted()
        return ClosedChangeSummary(diff: ConfigurationDiff.between(now, atQuit), settings: settingNames(atQuit.settings, now.settings),
                                   protection: protection, values: values, updated: updated)
    }

    static func settingNames(_ old: AppSettings, _ new: AppSettings) -> [String] {
        func file(_ settings: AppSettings) -> ArchiveFile? {
            try? ArchiveFile(SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [], blocklists: [], settings: settings, values: [:]))
        }
        guard let before = file(old), let after = file(new) else { return [] }
        return before.differingSettings(from: after)
    }

    public var isEmpty: Bool { diff.isEmpty && settings.isEmpty && protection.isEmpty && values.isEmpty }

    public var text: String {
        var parts = diff.sections.map { "\($0.title) (\($0.changes.count))" }
        if !settings.isEmpty { parts.append(stored("Settings (\(String(settings.count)))")) }
        if !values.isEmpty { parts.append(stored("Other saved values (\(String(values.count)))")) }
        parts += protection
        return parts.isEmpty ? stored("Saved details that are not named here") : parts.joined(separator: ", ")
    }

    public var detail: String {
        var parts = diff.sections.map { section in
            "\(section.title): " + section.changes.map { "\($0.kind.rawValue) \($0.name)" }.joined(separator: ", ")
        }
        if !settings.isEmpty { parts.append("Settings: " + settings.joined(separator: ", ")) }
        if !values.isEmpty { parts.append("Values: " + values.joined(separator: ", ")) }
        if !protection.isEmpty { parts.append("Protection: " + protection.joined(separator: ", ")) }
        if updated { parts.append("eNGF was updated in between") }
        return String(parts.joined(separator: "; ").prefix(1_000))
    }
}
