import Foundation
import ENGFCore
import os

extension AppModel {
    func restoreFeedCredentials() {
        for i in blocklists.indices {
            guard var auth = blocklists[i].feedAuth else { continue }
            let id = blocklists[i].id
            if !auth.apiKey.isEmpty {
                do {
                    try feedCredentials.setAPIKey(auth.apiKey, for: id)
                    persist(.blocklist(blocklists[i], withEntries: false))
                } catch {
                    log.error("Could not move a feed credential to the Keychain: \(error.localizedDescription, privacy: .public)")
                }
            } else {
                auth.apiKey = feedCredentials.apiKey(for: id) ?? ""
                blocklists[i].feedAuth = auth
            }
        }
    }

    func storeFeedCredential(_ auth: FeedAuth?, for id: UUID) {
        guard let key = auth?.apiKey, !key.isEmpty else { feedCredentials.removeAPIKey(for: id); return }
        do { try feedCredentials.setAPIKey(key, for: id) }
        catch { log.error("Could not save a feed credential to the Keychain: \(error.localizedDescription, privacy: .public)") }
    }

    @discardableResult
    public func subscribeToBlocklist(url: URL, name: String? = nil, feedAuth: FeedAuth? = nil, csvColumn: Int? = nil) async throws -> Blocklist {
        let auth = feedAuth
        if let existing = blocklists.first(where: { $0.remoteURL == url }) {
            if let i = blocklists.firstIndex(where: { $0.id == existing.id }), let auth, !auth.isEmpty,
               blocklists[i].feedAuth != auth {
                blocklists[i].feedAuth = auth
                storeFeedCredential(auth, for: blocklists[i].id)
                persist(.blocklist(blocklists[i], withEntries: false))
            }
            await refreshBlocklist(existing.id)
            if let list = blocklists.first(where: { $0.id == existing.id }) {
                if let error = list.lastError { throw NSError(domain: "io.github.usenetj23.engf", code: 3, userInfo: [NSLocalizedDescriptionKey: error]) }
                return list
            }
        }
        let parsed = try await Task.detached(priority: .userInitiated) { try await BlocklistDownload.fetch(url, auth: auth, csvColumn: csvColumn) }.value
        if let i = blocklists.firstIndex(where: { $0.remoteURL == url }) {
            apply(.success(parsed), toListAt: i, at: clock())
            return blocklists[i]
        }
        let now = clock()
        var list = Blocklist(name: name ?? Self.subscriptionName(for: url),
                             summary: "A list you subscribed to. eNGF downloads it again as often as the list asks (every week by default) and keeps the last good copy if a download fails. It reads the list as data only: one domain, address or range per line.",
                             source: .remote(url: url), entries: parsed.entries, updatedAt: now,
                             sortOrder: (blocklists.map(\.sortOrder).max() ?? -1) + 1, feedAuth: auth,
                             feedCsvColumn: csvColumn)
        list.checkedAt = now
        list.etag = parsed.etag
        list.lastModified = parsed.lastModified
        list.skippedLines = parsed.rejectedLines
        list.subscriptionInterval = parsed.refreshInterval
        storeFeedCredential(auth, for: list.id)
        blocklists.append(list)
        if var p = activeProfile { p.enabledBlocklistIDs.insert(list.id); updateProfile(p) }
        persist(.blocklist(list, withEntries: true))
        pushConfiguration()
        return list
    }

    public func refreshBlocklist(_ id: UUID) async {
        guard let url = blocklists.first(where: { $0.id == id })?.remoteURL, !refreshingBlocklistIDs.contains(id) else { return }
        refreshingBlocklistIDs.insert(id)
        defer { refreshingBlocklistIDs.remove(id) }
        let auth = blocklists.first(where: { $0.id == id })?.feedAuth
        let csvColumn = blocklists.first(where: { $0.id == id })?.feedCsvColumn
        let stored = blocklists.first(where: { $0.id == id })
        let validators = stored.flatMap { $0.entries.isEmpty ? nil : BlocklistDownload.Validators(etag: $0.etag, lastModified: $0.lastModified) }
        let result = await Task.detached(priority: .utility) { () -> Result<BlocklistParser.Result, Error> in
            do { return .success(try await BlocklistDownload.fetch(url, auth: auth, csvColumn: csvColumn, validators: validators)) } catch { return .failure(error) }
        }.value
        if case .failure(let error) = result, error is CancellationError || (error as? URLError)?.code == .cancelled { return }
        guard let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].remoteURL == url else { return }
        apply(result, toListAt: i, at: clock())
    }

    func reloadChangedImportedBlocklists() async {
        guard settings.autoUpdateBlocklists else { return }
        let imported = blocklists.compactMap { list -> (path: String, since: Date)? in
            if case .imported(let path) = list.source { (path, list.updatedAt) } else { nil }
        }
        guard !imported.isEmpty else { return }
        let changed = await Task.detached(priority: .utility) {
            imported.filter { list in
                let saved = (try? FileManager.default.attributesOfItem(atPath: list.path))?[.modificationDate] as? Date
                return saved.map { $0 > list.since } ?? false
            }.map(\.path)
        }.value
        for path in changed {
            do { try await importBlocklist(url: URL(fileURLWithPath: path)) }
            catch { Logger(subsystem: "io.github.usenetj23.engf.app", category: "blocklists").notice("an imported list was not read again: \(error.localizedDescription, privacy: .public)") }
        }
    }

    func refreshDueBlocklists(now: Date = Date()) {
        guard settings.autoUpdateBlocklists else { return }
        for list in blocklists where BlocklistDownload.isDue(list, now: now) && !refreshingBlocklistIDs.contains(list.id) {
            let id = list.id
            Task { [weak self] in await self?.refreshBlocklist(id) }
        }
    }

    func apply(_ result: Result<BlocklistParser.Result, Error>, toListAt i: Int, at now: Date) {
        blocklists[i].checkedAt = now
        if case .failure(let error) = result, case BlocklistDownload.Failure.notModified = error {
            blocklists[i].lastError = nil
            persist(.blocklist(blocklists[i], withEntries: false))
            return
        }
        switch result {
        case .success(let parsed):
            let changed = Set(parsed.entries.map(\.value)) != Set(blocklists[i].entries.map(\.value))
            if settings.reviewBlocklistUpdates, !blocklists[i].entries.isEmpty {
                blocklists[i].lastError = nil
                if changed { stageBlocklistUpdate(parsed, forListAt: i, at: now) } else { discardStagedUpdate(blocklists[i].id) }
                persist(.blocklist(blocklists[i], withEntries: false))
                return
            }
            blocklists[i].etag = parsed.etag
            blocklists[i].lastModified = parsed.lastModified
            blocklists[i].lastError = nil
            blocklists[i].skippedLines = parsed.rejectedLines
            blocklists[i].subscriptionInterval = parsed.refreshInterval
            if changed {
                discardStagedUpdate(blocklists[i].id)
                blocklists[i].entries = parsed.entries
                blocklists[i].updatedAt = now
                persist(.blocklist(blocklists[i], withEntries: true))
                pushConfiguration()
                return
            }
        case .failure(let error):
            if blocklists[i].lastError == nil { noticeListFailure(blocklists[i].name, error.localizedDescription) }
            blocklists[i].lastError = error.localizedDescription
            log.error("Blocklist download failed: \(error.localizedDescription, privacy: .public)")
        }
        persist(.blocklist(blocklists[i], withEntries: false))
    }

    static func subscriptionName(for url: URL) -> String {
        let file = url.lastPathComponent
        let host = url.host() ?? url.absoluteString
        return file.isEmpty || file == "/" ? host : "\(file) (\(host))"
    }
}
