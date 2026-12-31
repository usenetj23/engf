import Foundation
import Security

public protocol FeedCredentialStore: Sendable {
    func apiKey(for listID: UUID) -> String?
    func setAPIKey(_ key: String, for listID: UUID) throws
    func removeAPIKey(for listID: UUID)
    func storedKey(for listID: UUID) throws -> String?
}

public extension FeedCredentialStore {
    func storedKey(for listID: UUID) throws -> String? { apiKey(for: listID) }
}

public struct KeychainFeedCredentialStore: FeedCredentialStore {
    public static let defaultService = "io.github.usenetj23.engf.app.feed"
    public let service: String

    public let label: String

    public let thisDeviceOnly: Bool

    public init(service: String = KeychainFeedCredentialStore.defaultService, label: String = "eNGF blocklist feed", thisDeviceOnly: Bool = false) {
        self.service = service; self.label = label; self.thisDeviceOnly = thisDeviceOnly
    }

    private func query(_ listID: UUID) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
         kSecAttrAccount as String: listID.uuidString]
    }

    public func apiKey(for listID: UUID) -> String? {
        var q = query(listID)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public func storedKey(for listID: UUID) throws -> String? {
        var q = query(listID)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else { throw KeychainError(status: status) }
        return String(data: data, encoding: .utf8)
    }

    public func setAPIKey(_ key: String, for listID: UUID) throws {
        let data = Data(key.utf8)
        let update = SecItemUpdate(query(listID) as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw KeychainError(status: update) }
        var add = query(listID)
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = thisDeviceOnly ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly : kSecAttrAccessibleAfterFirstUnlock
        add[kSecAttrLabel as String] = label
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status: status) }
    }

    public func removeAPIKey(for listID: UUID) {
        _ = SecItemDelete(query(listID) as CFDictionary)
    }
}

public final class InMemoryFeedCredentialStore: FeedCredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [UUID: String] = [:]

    public init() {}

    public func apiKey(for listID: UUID) -> String? { lock.withLock { keys[listID] } }
    public func setAPIKey(_ key: String, for listID: UUID) throws { lock.withLock { keys[listID] = key } }
    public func removeAPIKey(for listID: UUID) { lock.withLock { _ = keys.removeValue(forKey: listID) } }
}

public struct KeychainError: Error, LocalizedError {
    public var status: OSStatus
    public var errorDescription: String? {
        let text = SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
        return tr("The keychain couldn’t store the key: \(text)")
    }
}
