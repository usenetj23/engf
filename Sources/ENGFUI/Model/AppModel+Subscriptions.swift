import Foundation
import ENGFCore
import os

extension AppModel {

    func restoreFeedCredentials() {
        for (i, list) in blocklists.enumerated() {
            guard var auth = list.feedAuth else { continue }
            guard auth.apiKey.isEmpty else {
                moveFeedKeyToKeychain(auth.apiKey, of: list)
                continue
            }
            auth.apiKey = feedCredentials.apiKey(for: list.id) ?? ""
            blocklists[i].feedAuth = auth
        }
    }

    private func moveFeedKeyToKeychain(_ key: String, of list: Blocklist) {
        do {
            try feedCredentials.setAPIKey(key, for: list.id)
            persist(.blocklist(list, withEntries: false))
        } catch {
            log.error("Could not move a feed credential to the Keychain: \(error.localizedDescription, privacy: .public)")
        }
    }

    func storeFeedCredential(_ auth: FeedAuth?, for id: UUID) {
        let key = auth?.apiKey ?? ""
        if key.isEmpty {
            feedCredentials.removeAPIKey(for: id)
            return
        }
        do { try feedCredentials.setAPIKey(key, for: id) } catch {
            log.error("Could not save a feed credential to the Keychain: \(error.localizedDescription, privacy: .public)")
        }
    }


    @discardableResult
    public func subscribeToBlocklist(url: URL, name: String? = nil, feedAuth: FeedAuth? = nil, csvColumn: Int? = nil) async throws -> Blocklist {
        if let known = blocklists.first(where: { $0.remoteURL == url }), let list = try await resubscribe(known.id, auth: feedAuth) {
            return list
        }
        let ownVerdict = ownConnectionVerdict()
        let parsed: BlocklistParser.Result
        do {
            parsed = try await Task.detached(priority: .userInitiated) {
                try await BlocklistDownload.fetch(url, auth: feedAuth, csvColumn: csvColumn)
            }.value
        } catch {
            let server = url.host() ?? url.absoluteString
            let own = SiteOwnProbe(ownVerdict(server, nil, UInt16(exactly: url.port ?? 443) ?? 443))
            guard own != .free else { throw error }
            throw NSError(domain: "io.github.usenetj23.engf", code: 4,
                          userInfo: [NSLocalizedDescriptionKey: own.explaining(error.localizedDescription, server: server)])
        }
        if let i = blocklists.firstIndex(where: { $0.remoteURL == url }) {
            apply(.success(parsed), toListAt: i, at: clock())
            return blocklists[i]
        }
        let list = Self.subscribedList(url: url, name: name, parsed: parsed, auth: feedAuth, csvColumn: csvColumn, at: clock())
        storeFeedCredential(feedAuth, for: list.id)
        let added = appendBlocklist(list)
        pushConfiguration()
        return added
    }

    private func resubscribe(_ id: UUID, auth: FeedAuth?) async throws -> Blocklist? {
        if let auth, !auth.isEmpty, let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].feedAuth != auth {
            blocklists[i].feedAuth = auth
            storeFeedCredential(auth, for: id)
            persist(.blocklist(blocklists[i], withEntries: false))
        }
        await refreshBlocklist(id)
        guard let list = blocklists.first(where: { $0.id == id }) else { return nil }
        if let problem = list.lastError {
            throw NSError(domain: "io.github.usenetj23.engf", code: 3, userInfo: [NSLocalizedDescriptionKey: problem])
        }
        return list
    }

    private static func subscribedList(url: URL, name: String?, parsed: BlocklistParser.Result, auth: FeedAuth?,
                                       csvColumn: Int?, at now: Date) -> Blocklist {
        var list = Blocklist(name: name ?? subscriptionName(for: url), summary: subscribedSummary, source: .remote(url: url),
                             entries: parsed.entries, updatedAt: now, feedAuth: auth, feedCsvColumn: csvColumn)
        list.checkedAt = now
        list.takeValidators(of: parsed)
        return list
    }

    static let subscribedSummary = "A list you subscribed to. eNGF downloads it again as often as the list asks "
        + "(every week by default) and keeps the last good copy if a download fails. It reads the list as data only: "
        + "one domain, address or range per line."

    static func subscriptionName(for url: URL) -> String {
        let host = url.host() ?? url.absoluteString
        let file = url.lastPathComponent
        guard !file.isEmpty, file != "/" else { return host }
        return "\(file) (\(host))"
    }


    public func refreshBlocklist(_ id: UUID) async {
        guard let list = blocklists.first(where: { $0.id == id }), let url = list.remoteURL,
              refreshingBlocklistIDs.insert(id).inserted else { return }
        defer { refreshingBlocklistIDs.remove(id) }
        let auth = list.feedAuth, csvColumn = list.feedCsvColumn
        let validators = list.entries.isEmpty ? nil : BlocklistDownload.Validators(etag: list.etag, lastModified: list.lastModified)
        let result = await Task.detached(priority: .utility) { () -> Result<BlocklistParser.Result, Error> in
            do { return .success(try await BlocklistDownload.fetch(url, auth: auth, csvColumn: csvColumn, validators: validators)) } catch {
                return .failure(error)
            }
        }.value
        if case .failure(let error) = result, Self.isCancellation(error) { return }
        guard let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].remoteURL == url else { return }
        apply(result, toListAt: i, at: clock())
    }

    private static func isCancellation(_ error: Error) -> Bool {
        error is CancellationError || (error as? URLError)?.code == .cancelled
    }

    func refreshDueBlocklists(now: Date = Date()) {
        guard settings.autoUpdateBlocklists else { return }
        let due = blocklists.filter { BlocklistDownload.isDue($0, now: now) && !refreshingBlocklistIDs.contains($0.id) }.map(\.id)
        for id in due {
            Task { [weak self] in await self?.refreshBlocklist(id) }
        }
    }

    func reloadChangedImportedBlocklists() async {
        guard settings.autoUpdateBlocklists else { return }
        let imported = blocklists.compactMap { list in list.importedPath.map { (path: $0, since: list.updatedAt) } }
        guard !imported.isEmpty else { return }
        let changed = await Task.detached(priority: .utility) {
            imported.filter { file in Self.modificationDate(of: file.path).map { $0 > file.since } ?? false }.map(\.path)
        }.value
        for path in changed {
            do { try await importBlocklist(url: URL(fileURLWithPath: path)) } catch {
                Logger(subsystem: "io.github.usenetj23.engf.app", category: "blocklists")
                    .notice("an imported list was not read again: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    private nonisolated static func modificationDate(of path: String) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: path))?[.modificationDate] as? Date
    }

    func apply(_ result: Result<BlocklistParser.Result, Error>, toListAt i: Int, at now: Date) {
        blocklists[i].checkedAt = now
        switch result {
        case .failure(BlocklistDownload.Failure.notModified):
            blocklists[i].lastError = nil
        case .failure(let error):
            recordFailure(error, ofListAt: i)
        case .success(let parsed):
            if takeDownload(parsed, forListAt: i, at: now) { return }
        }
        persist(.blocklist(blocklists[i], withEntries: false))
    }

    private func takeDownload(_ parsed: BlocklistParser.Result, forListAt i: Int, at now: Date) -> Bool {
        let differs = Set(parsed.entries.map(\.value)) != Set(blocklists[i].entries.map(\.value))
        blocklists[i].lastError = nil
        if settings.reviewBlocklistUpdates, !blocklists[i].entries.isEmpty {
            if differs { stageBlocklistUpdate(parsed, forListAt: i, at: now) } else { discardStagedUpdate(blocklists[i].id) }
            return false
        }
        blocklists[i].takeValidators(of: parsed)
        guard differs else { return false }
        discardStagedUpdate(blocklists[i].id)
        blocklists[i].entries = parsed.entries
        blocklists[i].updatedAt = now
        persist(.blocklist(blocklists[i], withEntries: true))
        pushConfiguration()
        return true
    }

    private func recordFailure(_ error: Error, ofListAt i: Int) {
        let reason = error.localizedDescription
        if blocklists[i].lastError == nil { noticeListFailure(blocklists[i].name, reason) }
        blocklists[i].lastError = reason
        log.error("Blocklist download failed: \(reason, privacy: .public)")
    }
}

extension Blocklist {
    mutating func takeValidators(of parsed: BlocklistParser.Result) {
        etag = parsed.etag
        lastModified = parsed.lastModified
        skippedLines = parsed.rejectedLines
        subscriptionInterval = parsed.refreshInterval
    }
}
