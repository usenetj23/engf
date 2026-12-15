import Foundation
import CryptoKit
import Testing
@testable import ENGFCore

@Suite("At rest vault") struct AtRestVaultTests {
    let key = SymmetricKey(size: .bits256)
    let message = Data("{\"rules\":[\"deny example.com\"]}".utf8)

    @Test func aSealedFileOpensAndIsNotReadable() throws {
        let sealed = try #require(AtRestVault.seal(message, with: key))
        #expect(sealed.starts(with: AtRestVault.marker))
        #expect(sealed.range(of: Data("example.com".utf8)) == nil)
        #expect(AtRestVault.open(sealed, with: key) == .decrypted(message))
    }

    @Test func thePreviousCopyIsSealedOnceTheNewFileIs() throws {
        let sealed = try #require(AtRestVault.seal(message, with: key))
        let copy = try #require(AtRestVault.previousCopy(of: message, sealingWith: key))
        #expect(copy.starts(with: AtRestVault.marker) && AtRestVault.open(copy, with: key) == .decrypted(message))
        #expect(AtRestVault.previousCopy(of: sealed, sealingWith: key) == sealed)
        #expect(AtRestVault.previousCopy(of: message, sealingWith: nil) == message)
    }

    @Test func twoSealsOfTheSameDataDiffer() throws {
        let first = AtRestVault.seal(message, with: key)
        let second = AtRestVault.seal(message, with: key)
        #expect(first != second)
    }

    @Test func aWrongOrMissingKeyIsUnreadable() throws {
        let sealed = try #require(AtRestVault.seal(message, with: key))
        #expect(AtRestVault.open(sealed, with: SymmetricKey(size: .bits256)) == .unreadable)
        #expect(AtRestVault.open(sealed, with: nil) == .unreadable)
    }

    @Test func aChangedFileIsUnreadable() throws {
        var sealed = try #require(AtRestVault.seal(message, with: key))
        sealed[sealed.count - 1] ^= 1
        #expect(AtRestVault.open(sealed, with: key) == .unreadable)
        var markerChanged = try #require(AtRestVault.seal(message, with: key))
        markerChanged.replaceSubrange(0..<8, with: Data("ENGFENC2".utf8))
        #expect(AtRestVault.open(markerChanged, with: key) == .plain(markerChanged))
    }

    @Test func aTruncatedSealedFileIsUnreadable() throws {
        let sealed = try #require(AtRestVault.seal(message, with: key))
        #expect(AtRestVault.open(sealed.prefix(AtRestVault.marker.count + 5), with: key) == .unreadable)
        #expect(AtRestVault.open(AtRestVault.marker, with: key) == .unreadable)
    }

    @Test func aFileFromBeforeEncryptionIsReadAsItIs() {
        #expect(AtRestVault.open(message, with: key) == .plain(message))
        #expect(AtRestVault.open(message, with: nil) == .plain(message))
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_KEYCHAIN_TESTS"] == "1", "Set ENGF_KEYCHAIN_TESTS=1 to use the Keychain"))
    func theKeychainKeyIsMadeOnceAndStable() throws {
        let provider = KeychainVaultKey(service: "io.github.usenetj23.engf.test-\(UUID().uuidString)")
        defer { provider.delete() }
        let first = try #require(provider.key())
        let again = KeychainVaultKey(service: provider.service, account: provider.account)
        #expect(again.key() == first)
    }
}
