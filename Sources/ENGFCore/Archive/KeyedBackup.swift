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
        func named(_ service: String, hasKey: Bool) -> String { hasKey ? tr("\(service) (key)") : service }
        var names: [String] = []
        if s.threatIntelProvider != .none { names.append(named(s.threatIntelProvider.title, hasKey: !s.threatIntelAPIKey.isEmpty)) }
        for account in s.threatIntelBackups { names.append(named(account.provider.title, hasKey: !account.apiKey.isEmpty)) }
        for (raw, key) in s.threatIntelParkedKeys.sorted(by: { $0.key < $1.key }) where !key.isEmpty {
            names.append(named(ThreatIntelProvider(rawValue: raw)?.title ?? raw, hasKey: true))
        }
        if !s.shodanAPIKey.isEmpty { names.append(named("Shodan", hasKey: true)) }
        if !s.censysToken.isEmpty { names.append(named("Censys", hasKey: true)) }
        if !s.urlscanAPIKey.isEmpty { names.append(named("urlscan.io", hasKey: true)) }
        if s.lookUpPrograms || !s.openHashToken.isEmpty { names.append(named("OpenHash", hasKey: !s.openHashToken.isEmpty)) }
        if s.aiExplanationsEnabled || !(aiKeys ?? [:]).isEmpty { names.append((aiKeys ?? [:]).isEmpty ? tr("AI explanations") : tr("AI explanations (key)")) }
        if !feedKeys.isEmpty { names.append(tr("\(feedKeys.count) blocklist feed keys")) }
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
            case .locked: tr("Settings are locked. Unlock them to back up the keys.")
            case .shortPassword: tr("The password needs at least \(KeyedBackupFile.minimumPasswordLength) characters.")
            case .notThisKind: tr("This is not an eNGF backup with keys.")
            case .wrongPassword: tr("The password is wrong, or the file was changed.")
            case .unreadable: tr("The backup could not be read.")
            }
        }
    }

    public static func isKeyedBackup(_ data: Data) -> Bool { data.starts(with: marker) }

    public static func seal(_ backup: KeyedBackup, password: String) throws -> Data {
        guard password.count >= minimumPasswordLength else { throw Failure.shortPassword }
        let plain = try ArchiveFile(backup).written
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
        do {
            let file = try ArchiveFile.read(.keyed, plain)
            var keyed = try file.known(KeyedBackup.self)
            file.fill(&keyed.backup)
            return keyed
        } catch ArchiveFile.Refusal.unreadable { throw Failure.unreadable } catch let refusal as ArchiveFile.Refusal {
            throw SettingsBackup.ReadError(refusal)
        }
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
