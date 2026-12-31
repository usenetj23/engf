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
    private let copy: @Sendable (CFDictionary) -> (OSStatus, Data?)
    private let add: @Sendable (CFDictionary) -> OSStatus

    public convenience init(service: String = "io.github.usenetj23.engf.at-rest", account: String = "configuration") {
        self.init(service: service, account: account, copy: { query in
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query, &item)
            return (status, item as? Data)
        }, add: { SecItemAdd($0, nil) })
    }

    init(service: String, account: String, copy: @escaping @Sendable (CFDictionary) -> (OSStatus, Data?), add: @escaping @Sendable (CFDictionary) -> OSStatus) {
        self.service = service; self.account = account; self.copy = copy; self.add = add
    }

    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }

    public func key() -> SymmetricKey? {
        lock.lock(); defer { lock.unlock() }
        if let cached { return cached }
        switch lookUp() {
        case .key(let existing): cached = existing; return existing
        case .silent: return nil
        case .gone: break
        }
        let fresh = SymmetricKey(size: .bits256)
        var item = query
        item[kSecValueData as String] = fresh.withUnsafeBytes { Data($0) }
        item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        item[kSecAttrLabel as String] = "eNGF configuration key"
        switch add(item as CFDictionary) {
        case errSecSuccess: cached = fresh
        case errSecDuplicateItem: cached = load()
        default: break
        }
        return cached
    }

    public enum Found: Sendable, Equatable {
        case key(SymmetricKey)
        case gone
        case silent

        init(_ status: OSStatus, _ data: Data?) {
            self = switch status {
            case errSecSuccess where data?.count == 32: .key(SymmetricKey(data: data ?? Data()))
            case errSecSuccess, errSecItemNotFound: .gone
            default: .silent
            }
        }
    }

    public func existing() -> Found {
        lock.withLock {
            if let cached { return .key(cached) }
            let found = lookUp()
            if case .key(let key) = found { cached = key }
            return found
        }
    }

    private func load() -> SymmetricKey? { if case .key(let key) = lookUp() { key } else { nil } }

    private func lookUp() -> Found {
        var q = query
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        let (status, data) = copy(q as CFDictionary)
        return Found(status, data)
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
