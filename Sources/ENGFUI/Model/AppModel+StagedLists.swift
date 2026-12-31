import Foundation
import ENGFCore
import os

public struct StagedBlocklistSummary: Sendable, Hashable {
    public var added: Int
    public var removed: Int
    public var receivedAt: Date
}

struct BlocklistStaging {
    var current: UUID?
    var receivedAt: Date
    var work: Task<Void, Never>
}

struct StagedBlocklistReview: Sendable {
    var receivedAt: Date
    var diff: BlocklistDiff
    var impact: [BlocklistAppImpact]
}

extension AppModel {
    static let stagedImpactDays = 30

    func stageBlocklistUpdate(_ parsed: BlocklistParser.Result, forListAt i: Int, at now: Date) {
        let id = blocklists[i].id
        let old = blocklists[i].entries
        let update = PendingBlocklistUpdate(listID: id, result: parsed, receivedAt: now)
        let stagedStore = stagedStore, token = UUID()
        let earlier = stagings[id]?.work
        let work = Task { [weak self] in
            await earlier?.value
            guard self?.stagings[id]?.current == token else { return }
            let summary = await Task.detached(priority: .utility) { () -> StagedBlocklistSummary? in
                do { try stagedStore.save(update) } catch {
                    Logger(subsystem: "io.github.usenetj23.engf.app", category: "blocklists")
                        .error("A blocklist update could not be kept for review: \(error.localizedDescription, privacy: .public)")
                    return nil
                }
                let diff = BlocklistDiff(old: old, new: update.entries)
                return StagedBlocklistSummary(added: diff.added.count, removed: diff.removed.count, receivedAt: now)
            }.value
            guard let self, stagings[id]?.current == token else { return stagedStore.remove(id) }
            if let summary { stagedBlocklistUpdates[id] = summary } else { discardStagedUpdate(id) }
        }
        stagings[id] = BlocklistStaging(current: token, receivedAt: now, work: work)
    }

    func stagedWork(_ id: UUID) async { await stagings[id]?.work.value }

    func discardStagedUpdate(_ id: UUID) {
        stagings[id]?.current = nil
        stagedStore.remove(id)
        stagedBlocklistUpdates[id] = nil
        if reviewedBlocklistID == id { reviewedBlocklistID = nil }
    }

    func loadStagedUpdates() {
        let stagedStore = stagedStore
        let lists = blocklists.map { ($0.id, $0.entries) }
        Task { [weak self] in
            let found = await Task.detached(priority: .utility) { () -> [UUID: StagedBlocklistSummary] in
                var result: [UUID: StagedBlocklistSummary] = [:]
                for (id, entries) in lists {
                    guard let update = stagedStore.load(id) else { continue }
                    let diff = BlocklistDiff(old: entries, new: update.entries)
                    if !diff.isEmpty { result[id] = .init(added: diff.added.count, removed: diff.removed.count, receivedAt: update.receivedAt) }
                    else { stagedStore.remove(id) }
                }
                return result
            }.value
            guard let self else { return }
            let onDisk = Set(stagedStore.pendingIDs())
            stagedBlocklistUpdates.merge(found.filter { stagings[$0.key] == nil && onDisk.contains($0.key) }) { _, new in new }
        }
    }

    func reviewStagedUpdate(_ id: UUID) async -> StagedBlocklistReview? {
        guard let list = blocklists.first(where: { $0.id == id }) else { return nil }
        let old = list.entries
        let before = BlocklistIndexCache.shared.index(for: [list])
        let since = clock().addingTimeInterval(-Double(Self.stagedImpactDays) * 86_400)
        let log = (try? await store.logEntries(LogQuery(), since: since, limit: LogEntry.maximumKept)) ?? []
        let stagedStore = stagedStore
        return await Task.detached(priority: .userInitiated) { () -> StagedBlocklistReview? in
            guard let update = stagedStore.load(id) else { return nil }
            return StagedBlocklistReview(receivedAt: update.receivedAt, diff: BlocklistDiff(old: old, new: update.entries),
                                         impact: BlocklistImpact.newlyBlocked(before: before, old: old, new: update.entries, log: log))
        }.value
    }

    @discardableResult
    func applyStagedUpdate(_ id: UUID, reviewed: Date, by origin: ChangeOrigin = .user) async -> Bool {
        let stagedStore = stagedStore
        let loaded = await Task.detached(priority: .userInitiated) { stagedStore.load(id) }.value
        guard isStagedNow(id, reviewed), loaded == nil || loaded?.receivedAt == reviewed else { return false }
        guard let update = loaded,
              let i = blocklists.firstIndex(where: { $0.id == id }) else { discardStagedUpdate(id); return true }
        let safe: PendingBlocklistUpdate
        do {
            safe = try update.keepingReachable()
        } catch {
            refuse(error, forListAt: i)
            discardStagedUpdate(id)
            return true
        }
        let isShrunken = isShrunken(safe.entries, forListAt: i)
        guard !isShrunken || permitsChange(by: origin) else { return false }
        if isShrunken {
            auditLog?.append("blocklist update applied", "\(blocklists[i].name): \(safe.entries.count) entries instead of \(blocklists[i].entries.count)")
        }
        blocklists[i].entries = safe.entries
        blocklists[i].etag = isShrunken ? nil : update.etag
        blocklists[i].lastModified = isShrunken ? nil : update.lastModified
        blocklists[i].heldUpdateCount = nil
        blocklists[i].skippedLines = safe.rejectedLines
        blocklists[i].subscriptionInterval = update.refreshInterval
        blocklists[i].updatedAt = clock()
        persist(.blocklist(blocklists[i], withEntries: true))
        pushConfiguration()
        discardStagedUpdate(id)
        return true
    }

    private func isStagedNow(_ id: UUID, _ date: Date) -> Bool {
        guard stagedBlocklistUpdates[id]?.receivedAt == date else { return false }
        guard let staging = stagings[id], staging.current != nil else { return true }
        return staging.receivedAt == date
    }

    func holdStagedUpdate(_ id: UUID) { discardStagedUpdate(id) }
}
