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

    public var encoded: String {
        String(decoding: (try? ConfigurationSnapshots.encoder.encode(self)) ?? Data(), as: UTF8.self)
    }

    public static func decode(_ text: String?) -> ConfigurationSeal? {
        guard let text, text.utf8.count < 4_096 else { return nil }
        return try? ConfigurationSnapshots.decoder.decode(ConfigurationSeal.self, from: Data(text.utf8))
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
        guard ConfigurationFingerprint.of(version) != ConfigurationFingerprint.of(current) else { return (.same, version) }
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

    static let protectionTitles = [StoreKey.mode: "Filter mode", StoreKey.filterEnabled: "Filter on or off",
                                   StoreKey.monitorOnly: "Monitoring only", StoreKey.lockdown: "Lockdown"]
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
        func fields(_ settings: AppSettings) -> [String: Data] {
            var normal = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [], blocklists: [], settings: settings, values: [:])
            normal = ConfigurationFingerprint.normalized(normal, omitted: [:]).backup
            guard let data = try? ConfigurationSnapshots.encoder.encode(normal.settings),
                  let object = try? JSONSerialization.jsonObject(with: ConfigurationFingerprint.canonical(data)) as? [String: Any] else { return [:] }
            return object.mapValues(ConfigurationFingerprint.serialized)
        }
        let before = fields(old), after = fields(new)
        return Set(before.keys).union(after.keys).filter { before[$0] != after[$0] }.sorted()
    }

    public var isEmpty: Bool { diff.isEmpty && settings.isEmpty && protection.isEmpty && values.isEmpty }

    public var text: String {
        var parts = diff.sections.map { "\($0.title) (\($0.changes.count))" }
        if !settings.isEmpty { parts.append("Settings (\(settings.count))") }
        if !values.isEmpty { parts.append("Other saved values (\(values.count))") }
        parts += protection
        return parts.isEmpty ? "Saved details that are not named here" : parts.joined(separator: ", ")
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
