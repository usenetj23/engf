import Foundation
import CryptoKit

public struct SyncCard: Codable, Sendable, Hashable, Identifiable {
    public static let fileSuffix = ".engfkey.json"
    public static let maxBytes = 16 * 1024

    public var id: String
    public var name: String
    public var agreementKey: Data
    public var signingKey: Data
    public var signature: Data

    public init(id: String, name: String, agreementKey: Data, signingKey: Data, signature: Data) {
        self.id = id; self.name = name; self.agreementKey = agreementKey; self.signingKey = signingKey; self.signature = signature
    }

    var signedBytes: Data { SyncSeal.fields([Data(id.utf8), Data(name.utf8), agreementKey, signingKey]) }

    public var fingerprint: String {
        let digest = SHA256.hash(data: SyncSeal.fields([Data(id.utf8), agreementKey, signingKey]))
        let hex = digest.prefix(10).map { String(format: "%02X", $0) }.joined()
        return stride(from: 0, to: hex.count, by: 4).map { i in
            String(hex[hex.index(hex.startIndex, offsetBy: i)..<hex.index(hex.startIndex, offsetBy: min(i + 4, hex.count))])
        }.joined(separator: " ")
    }

    public func sameKeys(as other: SyncCard) -> Bool {
        id == other.id && agreementKey == other.agreementKey && signingKey == other.signingKey
    }

    public static func fileName(machine: String, id: String) -> String {
        RuleSync.fileName(machine: machine, id: id).replacingOccurrences(of: RuleSync.fileSuffix, with: fileSuffix)
    }

    @available(macOS 26, *)
    public static func cards(in folder: URL, ownID: String) -> [SyncCard] {
        SyncFolderFiles.regular(in: folder, suffix: fileSuffix, maxBytes: maxBytes).prefix(32).compactMap { file in
            guard let data = try? Data(contentsOf: file.url), let card = try? JSONDecoder().decode(SyncCard.self, from: data),
                  card.id != ownID, card.isSelfSigned else { return nil }
            return card
        }
    }

    @available(macOS 26, *)
    public var isSelfSigned: Bool {
        guard let key = try? MLDSA65.PublicKey(rawRepresentation: signingKey),
              (try? XWingMLKEM768X25519.PublicKey(rawRepresentation: agreementKey)) != nil else { return false }
        return key.isValidSignature(signature, for: signedBytes, context: Data(SyncSeal.cardContext.utf8))
    }
}

public enum SyncFolderFiles {
    public struct File: Sendable { public var url: URL; public var modified: Date }

    public static func regular(in folder: URL, suffix: String, maxBytes: Int) -> [File] {
        let keys: [URLResourceKey] = [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey, .contentModificationDateKey]
        let urls = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: keys)) ?? []
        return urls.filter { $0.lastPathComponent.hasSuffix(suffix) }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .compactMap { url in
                guard let values = try? url.resourceValues(forKeys: Set(keys)), values.isRegularFile == true,
                      values.isSymbolicLink != true, (values.fileSize ?? .max) <= maxBytes else { return nil }
                return File(url: url, modified: values.contentModificationDate ?? .distantPast)
            }
    }

    public static func contents(of file: File, maxBytes: Int) -> Data? {
        guard let handle = try? FileHandle(forReadingFrom: file.url) else { return nil }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: maxBytes + 1), data.count <= maxBytes else { return nil }
        return data
    }
}

@available(macOS 26, *)
public struct SyncIdentity: Sendable {
    public let id: String
    let agreement: XWingMLKEM768X25519.PrivateKey
    let signing: MLDSA65.PrivateKey

    public init(id: String) throws {
        self.id = id
        agreement = try XWingMLKEM768X25519.PrivateKey()
        signing = try MLDSA65.PrivateKey()
    }

    private struct Stored: Codable { var id: String; var agreement: Data; var signing: Data }

    public init(stored: Data) throws {
        let s = try JSONDecoder().decode(Stored.self, from: stored)
        id = s.id
        agreement = try XWingMLKEM768X25519.PrivateKey(integrityCheckedRepresentation: s.agreement)
        signing = try MLDSA65.PrivateKey(integrityCheckedRepresentation: s.signing)
    }

    public var stored: Data {
        (try? JSONEncoder().encode(Stored(id: id, agreement: agreement.integrityCheckedRepresentation,
                                          signing: signing.integrityCheckedRepresentation))) ?? Data()
    }

    public var fingerprint: String {
        SyncCard(id: id, name: "", agreementKey: agreement.publicKey.rawRepresentation,
                 signingKey: signing.publicKey.rawRepresentation, signature: Data()).fingerprint
    }

    public func card(name: String) throws -> SyncCard {
        var card = SyncCard(id: id, name: name, agreementKey: agreement.publicKey.rawRepresentation,
                            signingKey: signing.publicKey.rawRepresentation, signature: Data())
        card.signature = try signing.signature(for: card.signedBytes, context: Data(SyncSeal.cardContext.utf8))
        return card
    }
}

public enum SyncSeal {
    public static let fileSuffix = ".engfrules.sealed"
    static let format = "eNGF sync 1"
    static let fileContext = "eNGF sync file"
    static let cardContext = "eNGF sync card"

    struct Envelope: Codable {
        struct Recipient: Codable { var id: String; var encapsulatedKey: Data; var wrappedKey: Data }
        var format: String
        var sender: String
        var recipients: [Recipient]
        var content: Data
        var signature: Data

        var signedBytes: Data {
            SyncSeal.fields([Data(format.utf8), Data(sender.utf8)]
                            + recipients.flatMap { [Data($0.id.utf8), $0.encapsulatedKey, $0.wrappedKey] } + [content])
        }
    }

    public enum Failure: Error, Equatable, LocalizedError {
        case noRecipients, unreadable, untrustedSender, badSignature, notForThisMac
        public var errorDescription: String? {
            switch self {
            case .noRecipients: tr("No Mac is trusted yet.")
            case .unreadable: tr("The file could not be read.")
            case .untrustedSender: tr("Written by a Mac that is not trusted here.")
            case .badSignature: tr("The signature does not verify: the file was changed or not written by that Mac.")
            case .notForThisMac: tr("The file is not encrypted for this Mac.")
            }
        }
    }

    static func fields(_ parts: [Data]) -> Data {
        parts.reduce(into: Data()) { out, part in
            var count = UInt32(part.count).bigEndian
            out.append(Data(bytes: &count, count: 4))
            out.append(part)
        }
    }

    static func info(sender: String, recipient: String) -> Data { fields([Data(format.utf8), Data(sender.utf8), Data(recipient.utf8)]) }

    @available(macOS 26, *)
    public static func seal(_ plain: Data, from identity: SyncIdentity, to recipients: [SyncCard]) throws -> Data {
        guard !recipients.isEmpty else { throw Failure.noRecipients }
        let key = SymmetricKey(size: .bits256)
        let aad = fields([Data(format.utf8), Data(identity.id.utf8)])
        guard let content = try AES.GCM.seal(plain, using: key, authenticating: aad).combined else { throw Failure.unreadable }
        let raw = key.withUnsafeBytes { Data($0) }
        let wrapped = try recipients.map { card -> Envelope.Recipient in
            let publicKey = try XWingMLKEM768X25519.PublicKey(rawRepresentation: card.agreementKey)
            var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                                         info: info(sender: identity.id, recipient: card.id))
            return .init(id: card.id, encapsulatedKey: sender.encapsulatedKey, wrappedKey: try sender.seal(raw))
        }
        var envelope = Envelope(format: format, sender: identity.id, recipients: wrapped, content: content, signature: Data())
        envelope.signature = try identity.signing.signature(for: envelope.signedBytes, context: Data(fileContext.utf8))
        return try JSONEncoder().encode(envelope)
    }

    @available(macOS 26, *)
    public static func open(_ file: Data, as identity: SyncIdentity, trusted: [SyncCard]) throws -> (sender: SyncCard, content: Data) {
        guard let envelope = try? JSONDecoder().decode(Envelope.self, from: file), envelope.format == format else { throw Failure.unreadable }
        guard let sender = trusted.first(where: { $0.id == envelope.sender }) else { throw Failure.untrustedSender }
        guard let verifier = try? MLDSA65.PublicKey(rawRepresentation: sender.signingKey),
              verifier.isValidSignature(envelope.signature, for: envelope.signedBytes, context: Data(fileContext.utf8))
        else { throw Failure.badSignature }
        guard let mine = envelope.recipients.first(where: { $0.id == identity.id }) else { throw Failure.notForThisMac }
        do {
            var recipient = try HPKE.Recipient(privateKey: identity.agreement, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                                               info: info(sender: envelope.sender, recipient: identity.id), encapsulatedKey: mine.encapsulatedKey)
            let key = SymmetricKey(data: try recipient.open(mine.wrappedKey))
            let box = try AES.GCM.SealedBox(combined: envelope.content)
            let plain = try AES.GCM.open(box, using: key, authenticating: fields([Data(format.utf8), Data(envelope.sender.utf8)]))
            return (sender, plain)
        } catch { throw Failure.unreadable }
    }
}
