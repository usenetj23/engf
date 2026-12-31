import Foundation
import ENGFCore
import os

extension AppModel {

    func restoreFeedCredentials() {
        for (i, list) in blocklists.enumerated() {
            guard var auth = list.feedAuth else { continue }
            guard auth.apiKey.isEmpty else {
                moveFeedKeyToKeychain(auth.apiKey, ofListAt: i)
                continue
            }
            auth.apiKey = feedCredentials.apiKey(for: list.id) ?? ""
            blocklists[i].feedAuth = auth
        }
    }

    private func moveFeedKeyToKeychain(_ key: String, ofListAt index: Int) {
        let list = blocklists[index]
        do {
            if let newer = try feedCredentials.storedKey(for: list.id), !newer.isEmpty { blocklists[index].feedAuth?.apiKey = newer }
            else { try feedCredentials.setAPIKey(key, for: list.id) }
            persistWithoutKey(list)
        } catch { feedKeyRefused(list.id, error) }
    }

    func persistWithoutKey(_ list: Blocklist) {
        persist(.setting(StoreKey.keysCleanup, "1"))
        persist(.blocklistWithoutKey(list))
        (isKeysCleanupDue, keysCleanupTriedAt) = (true, .distantPast)
    }

    private func feedKeyRefused(_ id: UUID, _ error: any Error) {
        log.error("Could not save a feed credential to the Keychain: \(error.localizedDescription, privacy: .public)")
        fail(tr("Couldn’t save a key in the Keychain"), [blocklist(id)?.name, error.localizedDescription].compactMap(\.self).joined(separator: ": "))
    }

    func storeFeedCredential(_ auth: FeedAuth?, for id: UUID) {
        let key = auth?.apiKey ?? ""
        if key.isEmpty {
            feedCredentials.removeAPIKey(for: id)
            return
        }
        do { try feedCredentials.setAPIKey(key, for: id) } catch { feedKeyRefused(id, error) }
    }


    @discardableResult
    public func subscribeToBlocklist(url: URL, name: String? = nil, feedAuth: FeedAuth? = nil, csvColumn: Int? = nil) async throws -> Blocklist {
        if let known = blocklists.first(where: { $0.remoteURL == url }), let list = try await resubscribe(known.id, auth: feedAuth) {
            return list
        }
        let explain = ownDownloadExplainer(url), fetch = fetchBlocklist
        let parsed: BlocklistParser.Result
        do {
            parsed = try await Task.detached(priority: .userInitiated) {
                try await fetch(url, feedAuth, csvColumn, nil)
            }.value
        } catch { throw explain(error) }
        if let known = blocklists.first(where: { $0.remoteURL == url }) {
            let old = known.entries, version = known.updatedAt
            let differs = await Task.detached(priority: .userInitiated) { Self.entriesDiffer(parsed.entries, from: old) }.value
            if let i = blocklists.firstIndex(where: { $0.remoteURL == url }) {
                apply(.success(parsed), toListAt: i, at: clock(), compared: Comparison(version: version, count: old.count, differs: differs))
                return try Self.updated(blocklists[i])
            }
        }
        let list = try Self.subscribedList(url: url, name: name, parsed: parsed, auth: feedAuth, csvColumn: csvColumn, at: clock())
        storeFeedCredential(feedAuth, for: list.id)
        let added = appendBlocklist(list)
        pushConfiguration()
        return added
    }

    func ownDownloadExplainer(_ url: URL) -> (Error) -> Error {
        let ownVerdict = ownConnectionVerdict()
        return { error in
            let server = url.host() ?? url.absoluteString
            let own = SiteOwnProbe(ownVerdict(server, nil, UInt16(exactly: url.port ?? 443) ?? 443))
            guard own != .free else { return error }
            return NSError(domain: "io.github.usenetj23.engf", code: 4,
                           userInfo: [NSLocalizedDescriptionKey: own.explaining(error.localizedDescription, server: server)])
        }
    }

    private func resubscribe(_ id: UUID, auth: FeedAuth?) async throws -> Blocklist? {
        if let auth, !auth.isEmpty, let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].feedAuth != auth {
            blocklists[i].feedAuth = auth
            storeFeedCredential(auth, for: id)
            persist(.blocklistWithoutKey(blocklists[i]))
        }
        await refreshBlocklist(id)
        guard let list = blocklists.first(where: { $0.id == id }) else { return nil }
        return try Self.updated(list)
    }

    private static func updated(_ list: Blocklist) throws -> Blocklist {
        guard let problem = list.updateProblem else { return list }
        throw NSError(domain: "io.github.usenetj23.engf", code: 3, userInfo: [NSLocalizedDescriptionKey: problem])
    }

    static func subscribedList(url: URL, name: String?, parsed: BlocklistParser.Result, auth: FeedAuth?,
                               csvColumn: Int?, at now: Date) throws -> Blocklist {
        let safe = try parsed.keepingReachable()
        var list = Blocklist(name: name ?? subscriptionName(for: url), summary: subscribedSummary, source: .remote(url: url),
                             entries: safe.entries, updatedAt: now, feedAuth: auth, feedCsvColumn: csvColumn)
        list.checkedAt = now
        list.takeValidators(of: safe)
        return list
    }

    static let subscribedSummary = stored("""
        A list you subscribed to. eNGF downloads it again as often as the list asks \
        (every week by default) and keeps the last good copy if a download fails. It reads the list as data only: \
        one domain, address or range per line.
        """)

    static func withCurrentSummary(_ list: Blocklist) -> Blocklist {
        guard list.summary.hasPrefix("A list you subscribed to. Egron ") else { return list }
        var renamed = list
        renamed.summary = subscribedSummary
        return renamed
    }

    static func subscriptionName(for url: URL) -> String {
        let host = url.host() ?? url.absoluteString
        let file = url.lastPathComponent
        guard !file.isEmpty, file != "/" else { return host }
        return "\(file) (\(host))"
    }


    public func refreshBlocklist(_ id: UUID) async {
        if let subscription = ruleSubscription(ofList: id) { return await refreshRuleGroup(subscription.id) }
        guard let list = blocklists.first(where: { $0.id == id }), let url = list.remoteURL,
              refreshingBlocklistIDs.insert(id).inserted else { return }
        defer { refreshingBlocklistIDs.remove(id) }
        let auth = list.feedAuth, csvColumn = list.feedCsvColumn
        let old = list.entries, oldVersion = list.updatedAt, fetch = fetchBlocklist
        let result = await Task.detached(priority: .utility) { () -> Result<(BlocklistParser.Result, Bool), Error> in
            do {
                let parsed = try await fetch(url, auth, csvColumn, Self.validators(of: list))
                return .success((parsed, Self.entriesDiffer(parsed.entries, from: old)))
            } catch {
                return .failure(error)
            }
        }.value
        if case .failure(let error) = result, Self.isCancellation(error) { return }
        guard let i = blocklists.firstIndex(where: { $0.id == id }), blocklists[i].remoteURL == url else { return }
        apply(result.map(\.0), toListAt: i, at: clock(),
              compared: (try? result.get()).map { Comparison(version: oldVersion, count: old.count, differs: $0.1) })
    }

    nonisolated static func validators(of list: Blocklist) -> BlocklistDownload.Validators? {
        guard !list.entries.isEmpty, list.entries.areReachable else { return nil }
        return BlocklistDownload.Validators(etag: list.etag, lastModified: list.lastModified)
    }

    nonisolated static func entriesDiffer(_ new: BlocklistEntries, from old: BlocklistEntries) -> Bool { new.differs(from: old) }

    struct Comparison {
        let version: Date
        let count: Int
        let differs: Bool
    }

    static func isCancellation(_ error: Error) -> Bool {
        error is CancellationError || (error as? URLError)?.code == .cancelled
    }

    func refreshDueBlocklists(now: Date = Date()) {
        refreshDueRuleGroups(now: now)
        guard settings.autoUpdateBlocklists else { return }
        let due = blocklists.filter { BlocklistDownload.isDue($0, now: now) && !refreshingBlocklistIDs.contains($0.id) && ruleSubscription(ofList: $0.id) == nil }.map(\.id)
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

    func apply(_ result: Result<BlocklistParser.Result, Error>, toListAt i: Int, at now: Date, compared: Comparison? = nil) {
        blocklists[i].checkedAt = now
        switch result {
        case .failure(BlocklistDownload.Failure.notModified):
            blocklists[i].lastError = nil
            blocklists[i].heldUpdateCount = nil
            discardStagedUpdate(blocklists[i].id)
        case .failure(let error):
            recordFailure(error, ofListAt: i)
        case .success(let parsed):
            do {
                if try takeDownload(parsed, forListAt: i, at: now, compared: compared) { return }
            } catch { refuse(error, forListAt: i) }
        }
        persist(.blocklist(blocklists[i], withEntries: false))
    }

    private func takeDownload(_ parsed: BlocklistParser.Result, forListAt i: Int, at now: Date, compared: Comparison?) throws -> Bool {
        let safe = try parsed.keepingReachable()
        let differs = if let compared, safe.entries.count == parsed.entries.count,
                         compared.version == blocklists[i].updatedAt, compared.count == blocklists[i].entries.count {
            compared.differs
        } else {
            Self.entriesDiffer(safe.entries, from: blocklists[i].entries)
        }
        blocklists[i].lastError = nil
        let taking = BlocklistDownload.take(isShrunken: isShrunken(safe.entries, forListAt: i), differs: differs,
                                            isReviewed: settings.reviewBlocklistUpdates, hasEntries: !blocklists[i].entries.isEmpty)
        if taking == .hold { return holdShrunken(safe, forListAt: i, at: now) }
        blocklists[i].heldUpdateCount = nil
        if taking == .review {
            stageBlocklistUpdate(safe, forListAt: i, at: now)
            return false
        }
        blocklists[i].takeValidators(of: safe)
        discardStagedUpdate(blocklists[i].id)
        guard taking == .replace else { return false }
        blocklists[i].entries = safe.entries
        blocklists[i].updatedAt = now
        persist(.blocklist(blocklists[i], withEntries: true))
        pushConfiguration()
        return true
    }

    func isShrunken(_ new: BlocklistEntries, forListAt i: Int) -> Bool {
        let old = blocklists[i].entries
        return BlocklistDownload.isShrunken(new.count, from: old.count) && BlocklistDownload.isShrunken(new.count, from: old.withoutTooBroad.count)
    }

    private func holdShrunken(_ parsed: BlocklistParser.Result, forListAt i: Int, at now: Date) -> Bool {
        let isNews = blocklists[i].heldUpdateReason == nil
        blocklists[i].heldUpdateCount = parsed.entries.count
        let isSaved = dropTooBroad(ofListAt: i)
        if isNews, let reason = blocklists[i].heldUpdateReason {
            noticeListFailure(blocklists[i].name, reason)
            auditLog?.append("blocklist update held", "\(blocklists[i].name): \(parsed.entries.count) entries instead of \(blocklists[i].entries.count)")
        }
        var update = parsed
        (update.etag, update.lastModified) = (nil, nil)
        stageBlocklistUpdate(update, forListAt: i, at: now)
        return isSaved
    }

    func refuse(_ error: Error, forListAt i: Int) {
        recordFailure(error, ofListAt: i)
        if !dropTooBroad(ofListAt: i) { persist(.blocklist(blocklists[i], withEntries: false)) }
    }

    private func dropTooBroad(ofListAt i: Int) -> Bool {
        let kept = blocklists[i].entries.withoutTooBroad
        guard kept.count < blocklists[i].entries.count else { return false }
        blocklists[i].skippedLines = (blocklists[i].skippedLines ?? 0) + blocklists[i].entries.count - kept.count
        blocklists[i].entries = kept
        blocklists[i].updatedAt = clock()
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
