import Foundation
import CryptoKit
import CommonCrypto

public struct KeyedBackup: Codable, Sendable {
    public var backup: SettingsBackup
    public var feedKeys: [UUID: String]
    public var aiKeys: [UUID: String]?

    public init(backup: SettingsBackup, feedKeys: [UUID: String], aiKeys: [UUID: String]? = nil) {
        self.backup = backup; self.feedKeys = feedKeys; self.aiKeys = aiKeys
    }

    public var services: [String] {
        let s = backup.settings
        var names: [String] = []
        if s.threatIntelProvider != .none { names.append(s.threatIntelProvider.title + (s.threatIntelAPIKey.isEmpty ? "" : " (key)")) }
        for account in s.threatIntelBackups { names.append(account.provider.title + (account.apiKey.isEmpty ? "" : " (key)")) }
        for (raw, key) in s.threatIntelParkedKeys.sorted(by: { $0.key < $1.key }) where !key.isEmpty {
            names.append((ThreatIntelProvider(rawValue: raw)?.title ?? raw) + " (key)")
        }
        if !s.shodanAPIKey.isEmpty { names.append("Shodan (key)") }
        if !s.censysToken.isEmpty { names.append("Censys (key)") }
        if !s.urlscanAPIKey.isEmpty { names.append("urlscan.io (key)") }
        if s.lookUpPrograms || !s.openHashToken.isEmpty { names.append("OpenHash" + (s.openHashToken.isEmpty ? "" : " (key)")) }
        if s.aiExplanationsEnabled || !(aiKeys ?? [:]).isEmpty { names.append("AI explanations" + ((aiKeys ?? [:]).isEmpty ? "" : " (key)")) }
        if !feedKeys.isEmpty { names.append("\(feedKeys.count) blocklist feed key\(feedKeys.count == 1 ? "" : "s")") }
        return names
    }
}

public enum KeyedBackupFile {
    public static let marker = Data("ENGFKBK1".utf8)
    public static let fileExtension = "engfbackup"
    public static let minimumPasswordLength = 12
    static let iterations: UInt32 = 600_000
    static let iterationRange: ClosedRange<UInt32> = 100_000...5_000_000
    static let saltLength = 16
    static let headerLength = 8 + 4 + 16

    public enum Failure: Error, Equatable, LocalizedError {
        case shortPassword, notThisKind, wrongPassword, unreadable, locked
        public var errorDescription: String? {
            switch self {
            case .locked: "Settings are locked. Unlock them to back up the keys."
            case .shortPassword: "The password needs at least \(KeyedBackupFile.minimumPasswordLength) characters."
            case .notThisKind: "This is not an eNGF backup with keys."
            case .wrongPassword: "The password is wrong, or the file was changed."
            case .unreadable: "The backup could not be read."
            }
        }
    }

    public static func isKeyedBackup(_ data: Data) -> Bool { data.starts(with: marker) }

    public static func seal(_ backup: KeyedBackup, password: String) throws -> Data {
        guard password.count >= minimumPasswordLength else { throw Failure.shortPassword }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        let plain = try encoder.encode(backup)
        var salt = Data(count: saltLength)
        guard salt.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, saltLength, $0.baseAddress!) }) == errSecSuccess
        else { throw Failure.unreadable }
        var count = iterations.bigEndian
        let header = marker + Data(bytes: &count, count: 4) + salt
        let key = try derive(password, salt: salt, iterations: iterations)
        guard let combined = try AES.GCM.seal(plain, using: key, authenticating: header).combined else { throw Failure.unreadable }
        return header + combined
    }

    public static func open(_ data: Data, password: String) throws -> KeyedBackup {
        guard isKeyedBackup(data), data.count > headerLength, data.count <= SettingsBackup.maxBytes else { throw Failure.notThisKind }
        let header = data.prefix(headerLength)
        let count = header.dropFirst(8).prefix(4).reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        guard iterationRange.contains(count) else { throw Failure.unreadable }
        let salt = header.suffix(saltLength)
        let key = try derive(password, salt: Data(salt), iterations: count)
        let plain: Data
        do {
            let box = try AES.GCM.SealedBox(combined: data.dropFirst(headerLength))
            plain = try AES.GCM.open(box, using: key, authenticating: Data(header))
        } catch { throw Failure.wrongPassword }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        guard let keyed = try? decoder.decode(KeyedBackup.self, from: plain) else { throw Failure.unreadable }
        let checked = try SettingsBackup.decode(try { let e = JSONEncoder(); e.dateEncodingStrategy = .secondsSince1970; return try e.encode(keyed.backup) }())
        return KeyedBackup(backup: checked, feedKeys: keyed.feedKeys, aiKeys: keyed.aiKeys)
    }

    static func derive(_ password: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
        let secret = Array(password.utf8)
        var key = [UInt8](repeating: 0, count: 32)
        let status = salt.withUnsafeBytes { saltBytes in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), secret.map { Int8(bitPattern: $0) }, secret.count,
                                 saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                                 CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), iterations, &key, key.count)
        }
        guard status == kCCSuccess else { throw Failure.unreadable }
        return SymmetricKey(data: key)
    }
}

public extension AppSettings {
    func loweredProtection(by file: AppSettings) -> [String] {
        var found: [String] = []
        func turnsOn(_ path: KeyPath<AppSettings, Bool>, _ name: String) { if file[keyPath: path] && !self[keyPath: path] { found.append(name) } }
        func turnsOff(_ path: KeyPath<AppSettings, Bool>, _ name: String) { if !file[keyPath: path] && self[keyPath: path] { found.append(name) } }
        func sends(_ path: KeyPath<AppSettings, String>, _ name: String) {
            let value = file[keyPath: path]
            if !value.isEmpty && value != self[keyPath: path] { found.append("\(name) \(value)") }
        }
        turnsOn(\.commandLineEnabled, "command line access")
        turnsOn(\.commandLineMayChange, "changes from the command line")
        turnsOn(\.shortcutsMayLowerProtection, "Shortcuts that lower protection")
        turnsOn(\.shortcutsMayReadConnections, "Shortcuts that read connections")
        turnsOn(\.allowUnanswered, "allowing unanswered alerts")
        turnsOn(\.newAppsLetThrough, "letting new applications through")
        turnsOff(\.settingsEditingProtected, "no settings lock")
        turnsOff(\.ignoreSyntheticInput, "accepting synthetic clicks")
        turnsOn(\.aiIncludesCommandLine, "command lines in AI questions")
        turnsOff(\.reviewsAIRequests, "AI questions sent without showing them")
        sends(\.detonationAnalyzerPath, "running")
        sends(\.webhookURL, "webhook to")
        sends(\.syslogTarget, "log forwarding to")
        turnsOn(\.syslogAuditRecords, "audit log forwarding")
        sends(\.dnsUpstreamURL, "DNS through")
        sends(\.exitLookupURL, "exit lookup through")
        if file.dnsAppResolvers.contains(where: { !dnsAppResolvers.contains($0) }) { found.append("DNS resolvers for single apps") }
        for app in file.inspectionExemptApps where !inspectionExemptApps.contains(app) { found.append("no intrusion prevention for \(app.name)") }
        for folder in file.ruleSyncFolders where !ruleSyncFolders.contains(folder) { found.append("rule sync with \(folder)") }
        let trusted = Set(ruleSyncTrustedPeers.map(\.id))
        for card in file.ruleSyncTrustedPeers where !trusted.contains(card.id) { found.append("trusting rules from \(card.name)") }
        return found
    }

    func takingEverything(from file: AppSettings) -> AppSettings {
        var result = file
        func keep<Value>(_ path: WritableKeyPath<AppSettings, Value>) { result[keyPath: path] = self[keyPath: path] }
        keep(\.ruleSyncID); keep(\.reportFolderBookmark); keep(\.reportLastRun); keep(\.learningUntil); keep(\.learningReviewSince)
        keep(\.callProfileID)
        return result
    }
}
