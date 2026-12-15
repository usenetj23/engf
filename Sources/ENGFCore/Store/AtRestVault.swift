import Foundation
import CryptoKit
import Security

public enum AtRestVault {
    public static let marker = Data("ENGFENC1".utf8)

    public enum Opened: Equatable {
        case plain(Data)
        case decrypted(Data)
        case unreadable
    }

    public static func seal(_ data: Data, with key: SymmetricKey) -> Data? {
        guard let box = try? AES.GCM.seal(data, using: key, authenticating: marker), let combined = box.combined else { return nil }
        return marker + combined
    }

    public static func previousCopy(of current: Data, sealingWith key: SymmetricKey?) -> Data? {
        guard let key, !current.starts(with: marker) else { return current }
        return seal(current, with: key)
    }

    public static func open(_ stored: Data, with key: SymmetricKey?) -> Opened {
        guard stored.starts(with: marker) else { return .plain(stored) }
        guard let key, let box = try? AES.GCM.SealedBox(combined: stored.dropFirst(marker.count)),
              let plain = try? AES.GCM.open(box, using: key, authenticating: marker) else { return .unreadable }
        return .decrypted(plain)
    }
}

public protocol VaultKeyProvider: Sendable {
    func key() -> SymmetricKey?
}

public final class KeychainVaultKey: VaultKeyProvider, @unchecked Sendable {
    public let service: String
    public let account: String
    private let lock = NSLock()
    private var cached: SymmetricKey?

    public init(service: String = "io.github.usenetj23.engf.at-rest", account: String = "configuration") {
        self.service = service; self.account = account
    }

    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }

    public func key() -> SymmetricKey? {
        lock.lock(); defer { lock.unlock() }
        if let cached { return cached }
        if let existing = load() { cached = existing; return existing }
        let fresh = SymmetricKey(size: .bits256)
        var add = query
        add[kSecValueData as String] = fresh.withUnsafeBytes { Data($0) }
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        add[kSecAttrLabel as String] = "eNGF configuration key"
        switch SecItemAdd(add as CFDictionary, nil) {
        case errSecSuccess: cached = fresh
        case errSecDuplicateItem: cached = load()
        default: break
        }
        return cached
    }

    private func load() -> SymmetricKey? {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let data = item as? Data, data.count == 32 else { return nil }
        return SymmetricKey(data: data)
    }

    public func delete() {
        lock.lock(); defer { lock.unlock() }
        _ = SecItemDelete(query as CFDictionary)
        cached = nil
    }
}

public struct StaticVaultKey: VaultKeyProvider {
    private let value: SymmetricKey?
    public init(_ value: SymmetricKey?) { self.value = value }
    public func key() -> SymmetricKey? { value }
}
