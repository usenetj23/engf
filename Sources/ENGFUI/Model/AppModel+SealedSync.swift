import Foundation
import ENGFCore

extension AppModel {
    static let syncIdentityKeyID = UUID(uuidString: "00000000-0000-0000-0000-00000000A010")!

    public var canSealSync: Bool {
        if #available(macOS 26, *) { true } else { false }
    }

    var syncMachineName: String { Host.current().localizedName ?? "Mac" }

    @available(macOS 26, *)
    func syncIdentity(create: Bool = true) -> SyncIdentity? {
        let id = settings.ruleSyncID
        guard !id.isEmpty else { return nil }
        if let cached = cachedSyncIdentity as? SyncIdentity, cached.id == id { return cached }
        let identity = loadOrMakeSyncIdentity(id: id, create: create)
        if identity != nil { cachedSyncIdentity = identity }
        return identity
    }

    @available(macOS 26, *)
    private func loadOrMakeSyncIdentity(id: String, create: Bool) -> SyncIdentity? {
        let stored: String?
        do { stored = try syncKeyStore.storedKey(for: Self.syncIdentityKeyID) } catch {
            if create { fail(tr("Couldn’t read the keys for encrypted sync"), error.localizedDescription) }
            return nil
        }
        if let stored, let data = Data(base64Encoded: stored), let identity = try? SyncIdentity(stored: data), identity.id == id { return identity }
        guard create else { return nil }
        do {
            let identity = try SyncIdentity(id: id)
            try syncKeyStore.setAPIKey(identity.stored.base64EncodedString(), for: Self.syncIdentityKeyID)
            return identity
        } catch {
            fail(tr("Couldn’t make the keys for encrypted sync"), error.localizedDescription)
            return nil
        }
    }

    var ownSyncFingerprint: String? {
        guard #available(macOS 26, *), settings.ruleSyncSealed, let identity = syncIdentity(create: false) else { return nil }
        return identity.fingerprint
    }

    func untrustedSyncCards() async -> [SyncCard] {
        guard #available(macOS 26, *), settings.ruleSyncSealed else { return [] }
        let folders = settings.ruleSyncFolders, id = settings.ruleSyncID, trusted = settings.ruleSyncTrustedPeers
        let cards = await Task.detached(priority: .userInitiated) {
            folders.flatMap { SyncCard.cards(in: URL(fileURLWithPath: $0), ownID: id) }
        }.value
        var seen = Set<String>()
        return cards.filter { card in
            seen.insert(card.id + card.fingerprint).inserted && !trusted.contains { $0.sameKeys(as: card) }
        }
    }

    func trustSyncPeer(_ card: SyncCard) {
        guard #available(macOS 26, *), card.isSelfSigned else { return }
        updateSettings(by: .user) { s in
            s.ruleSyncTrustedPeers.removeAll { $0.id == card.id }
            s.ruleSyncTrustedPeers.append(card)
        }
        lastSealedSync = nil
        scheduleRuleSync()
    }

    func removeSyncPeer(_ id: String) {
        updateSettings(by: .user) { $0.ruleSyncTrustedPeers.removeAll { $0.id == id } }
        lastSealedSync = nil
        scheduleRuleSync()
    }

    func setSealedSync(_ on: Bool, by origin: ChangeOrigin = .user) {
        guard !on || canSealSync, permitsChange(by: origin, raisesProtection: on) else { return }
        updateSettings(by: .user) { $0.ruleSyncSealed = on }
        if on, #available(macOS 26, *) { ensureInstallationID(); _ = syncIdentity() }
        lastSealedSync = nil
        scheduleRuleSync()
    }

    nonisolated static func removeSealedFiles(folders: [String], name: String, cardName: String) {
        let sealedName = name.replacingOccurrences(of: RuleSync.fileSuffix, with: SyncSeal.fileSuffix)
        for folder in folders {
            let base = URL(fileURLWithPath: folder)
            try? FileManager.default.removeItem(at: base.appendingPathComponent(sealedName))
            try? FileManager.default.removeItem(at: base.appendingPathComponent(cardName))
        }
    }

    @available(macOS 26, *)
    func writeSealedSyncFiles(_ archive: RulesArchive, data: Data, folders: [String], name: String) async throws {
        guard let identity = syncIdentity() else { throw SyncSeal.Failure.unreadable }
        let machine = syncMachineName
        let cardName = SyncCard.fileName(machine: machine, id: identity.id)
        let card = try cachedSyncCard(identity, name: machine)
        let sealedName = name.replacingOccurrences(of: RuleSync.fileSuffix, with: SyncSeal.fileSuffix)
        let trusted = settings.ruleSyncTrustedPeers
        let recipients = trusted.map(\.id).sorted()
        var unchanged = false
        if let last = lastSealedSync, last.recipients == recipients, last.folders == folders {
            var previous = last.archive
            previous.exportedAt = archive.exportedAt
            unchanged = previous == archive
        }
        let missing = await Task.detached(priority: .utility) {
            folders.contains { !FileManager.default.fileExists(atPath: URL(fileURLWithPath: $0).appendingPathComponent(sealedName).path) }
        }.value
        let sealed: Data? = trusted.isEmpty || (unchanged && !missing) ? nil : try SyncSeal.seal(data, from: identity, to: trusted)
        try await Task.detached(priority: .utility) {
            var failure: (any Error)?
            let files = FileManager.default
            for folder in folders {
                let base = URL(fileURLWithPath: folder)
                do {
                    try? files.removeItem(at: base.appendingPathComponent(name))
                    let cardFile = base.appendingPathComponent(cardName)
                    let current = (try? Data(contentsOf: cardFile)).flatMap { try? JSONDecoder().decode(SyncCard.self, from: $0) }
                    if current.map({ !$0.sameKeys(as: card) || $0.name != machine }) ?? true {
                        try JSONEncoder().encode(card).write(to: cardFile, options: .atomic)
                    }
                    let sealedFile = base.appendingPathComponent(sealedName)
                    if trusted.isEmpty { try? files.removeItem(at: sealedFile) }
                    if let sealed { try sealed.write(to: sealedFile, options: .atomic) }
                } catch { failure = error }
            }
            if let failure { throw failure }
        }.value
        if sealed != nil || trusted.isEmpty { lastSealedSync = trusted.isEmpty ? nil : (archive, recipients, folders) }
    }

    @available(macOS 26, *)
    private func cachedSyncCard(_ identity: SyncIdentity, name: String) throws -> SyncCard {
        if let card = cachedSyncCardValue, card.id == identity.id, card.name == name { return card }
        let card = try identity.card(name: name)
        cachedSyncCardValue = card
        return card
    }

    @available(macOS 26, *)
    func sealedSyncPeers(folders: [String]) async -> (peers: [RuleSync.Peer], problems: [String: String]) {
        guard let identity = syncIdentity() else { return ([], [:]) }
        let trusted = settings.ruleSyncTrustedPeers, ownID = identity.id
        let trustedTags = Set(trusted.map { "(\($0.id.prefix(8)))\(SyncSeal.fileSuffix)" })
        let files = await Task.detached(priority: .userInitiated) { () -> [(URL, Date, Data)] in
            folders.flatMap { folder -> [(URL, Date, Data)] in
                let urls = SyncFolderFiles.regular(in: URL(fileURLWithPath: folder), suffix: SyncSeal.fileSuffix,
                                                   maxBytes: RulesArchive.maxBytes * 2)
                    .filter { !$0.url.lastPathComponent.hasSuffix("(\(ownID.prefix(8)))\(SyncSeal.fileSuffix)") }
                let named = urls.filter { file in trustedTags.contains { file.url.lastPathComponent.hasSuffix($0) } }
                let others = urls.filter { file in !trustedTags.contains { file.url.lastPathComponent.hasSuffix($0) } }.prefix(8)
                return (named + others).compactMap { file in
                    SyncFolderFiles.contents(of: file, maxBytes: RulesArchive.maxBytes * 2).map { (file.url, file.modified, $0) }
                }
            }
        }.value
        var opened: [(name: String, modified: Date, sender: SyncCard, archive: RulesArchive)] = []
        var problems: [String: String] = [:]
        for (url, modified, data) in files {
            let fileName = String(url.lastPathComponent.dropLast(SyncSeal.fileSuffix.count))
            do {
                let (sender, content) = try SyncSeal.open(data, as: identity, trusted: trusted)
                opened.append((fileName, modified, sender, try RulesArchive.decode(content)))
            } catch {
                problems[fileName] = error.localizedDescription
            }
        }
        var peers: [RuleSync.Peer] = []
        for (senderID, files) in Dictionary(grouping: opened, by: { $0.sender.id }) {
            guard let newest = files.max(by: { $0.archive.exportedAt < $1.archive.exportedAt }) else { continue }
            if let seen = syncSealedSeen[senderID], newest.archive.exportedAt < seen {
                problems[newest.name] = tr("Older than a file already read from \(newest.sender.name): set aside.")
                continue
            }
            if syncSealedSeen[senderID].map({ newest.archive.exportedAt > $0 }) ?? true {
                syncSealedSeen[senderID] = newest.archive.exportedAt
                persistSyncSealedSeen()
            }
            peers.append(RuleSync.Peer(name: "\(newest.sender.name) (\(senderID.prefix(8)))", modified: newest.modified, archive: newest.archive))
        }
        return (peers, problems)
    }

    private func persistSyncSealedSeen() {
        guard let data = try? JSONEncoder().encode(syncSealedSeen), let json = String(data: data, encoding: .utf8) else { return }
        persist(.setting(StoreKey.syncSealedSeen, json))
    }
}
