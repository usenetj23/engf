import Foundation
import ENGFCore
import os

public struct StagedBlocklistSummary: Sendable, Hashable {
    public var added: Int
    public var removed: Int
    public var receivedAt: Date
}

struct StagedBlocklistReview: Sendable {
    var diff: BlocklistDiff
    var impact: [BlocklistAppImpact]
}

extension AppModel {
    static let stagedImpactDays = 30

    func stageBlocklistUpdate(_ parsed: BlocklistParser.Result, forListAt i: Int, at now: Date) {
        let id = blocklists[i].id
        let old = blocklists[i].entries
        let update = PendingBlocklistUpdate(listID: id, result: parsed, receivedAt: now)
        let stagedStore = stagedStore
        Task { [weak self] in
            let summary = await Task.detached(priority: .utility) { () -> StagedBlocklistSummary? in
                do { try stagedStore.save(update) } catch {
                    Logger(subsystem: "io.github.usenetj23.engf.app", category: "blocklists")
                        .error("A blocklist update could not be kept for review: \(error.localizedDescription, privacy: .public)")
                    return nil
                }
                let diff = BlocklistDiff(old: old, new: update.entries)
                return StagedBlocklistSummary(added: diff.added.count, removed: diff.removed.count, receivedAt: now)
            }.value
            if let summary { self?.stagedBlocklistUpdates[id] = summary }
        }
    }

    func discardStagedUpdate(_ id: UUID) {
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
            self?.stagedBlocklistUpdates.merge(found) { _, new in new }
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
            return StagedBlocklistReview(diff: BlocklistDiff(old: old, new: update.entries),
                                         impact: BlocklistImpact.newlyBlocked(before: before, old: old, new: update.entries, log: log))
        }.value
    }

    func applyStagedUpdate(_ id: UUID) async {
        let stagedStore = stagedStore
        guard let update = await Task.detached(priority: .userInitiated, operation: { stagedStore.load(id) }).value,
              let i = blocklists.firstIndex(where: { $0.id == id }) else { discardStagedUpdate(id); return }
        let safe: PendingBlocklistUpdate
        do {
            safe = try update.keepingReachable()
        } catch {
            refuse(error, forListAt: i)
            discardStagedUpdate(id)
            return
        }
        blocklists[i].entries = safe.entries
        blocklists[i].etag = update.etag
        blocklists[i].lastModified = update.lastModified
        blocklists[i].skippedLines = safe.rejectedLines
        blocklists[i].subscriptionInterval = update.refreshInterval
        blocklists[i].updatedAt = clock()
        persist(.blocklist(blocklists[i], withEntries: true))
        pushConfiguration()
        discardStagedUpdate(id)
    }

    func holdStagedUpdate(_ id: UUID) { discardStagedUpdate(id) }
}
