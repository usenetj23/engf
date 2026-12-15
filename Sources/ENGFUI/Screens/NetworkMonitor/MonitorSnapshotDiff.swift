import Foundation
import ENGFCore

nonisolated struct SnapshotDiff: Sendable, Equatable {
    var new: Set<String> = []
    var unchangedCount = 0
    var changed: Set<String> = []
    var gone: Set<String> = []

    static func compute(previous: [Connection], previousIndex: [String: Int], current: [Connection]) -> SnapshotDiff {
        var diff = SnapshotDiff()
        var seen = Set<Int>()
        for c in current {
            guard let i = previousIndex[c.id] else { diff.new.insert(c.id); continue }
            seen.insert(i)
            if previous[i] == c { diff.unchangedCount += 1 } else { diff.changed.insert(c.id) }
        }
        if seen.count < previous.count {
            for (i, c) in previous.enumerated() where !seen.contains(i) { diff.gone.insert(c.id) }
        }
        return diff
    }

    static func compute(previous: [String: Connection], current: [String: Connection]) -> SnapshotDiff {
        let old = Array(previous.values)
        return compute(previous: old, previousIndex: Dictionary(uniqueKeysWithValues: old.enumerated().map { ($1.id, $0) }),
                       current: Array(current.values))
    }
}

nonisolated struct MonitorSnapshotTracker: Sendable {
    static let goneRetention: TimeInterval = 10
    static let newRetention: TimeInterval = 3

    struct Result: Sendable, Equatable {
        var diff: SnapshotDiff
        var gone: [Connection]
        var newIDs: Set<String>
        var nextExpiry: Date?
    }

    private var previous: [Connection] = []
    private var previousIndex: [String: Int] = [:]
    private var ghosts: [String: (connection: Connection, since: Date)] = [:]
    private var firstShown: [String: Date] = [:]
    private var hasSnapshot = false

    init() {}

    mutating func reset() { self = MonitorSnapshotTracker() }

    mutating func advance(to current: [Connection], now: Date) -> Result {
        let diff = SnapshotDiff.compute(previous: previous, previousIndex: previousIndex, current: current)
        if hasSnapshot {
            for id in diff.gone where ghosts[id] == nil { if let i = previousIndex[id] { ghosts[id] = (previous[i], now) } }
            for id in diff.new { firstShown[id] = now }
        }
        if !ghosts.isEmpty { for c in current { ghosts[c.id] = nil } }
        ghosts = ghosts.filter { now.timeIntervalSince($0.value.since) < Self.goneRetention }
        if !firstShown.isEmpty {
            let present = Set(current.lazy.map(\.id))
            firstShown = firstShown.filter { present.contains($0.key) && now.timeIntervalSince($0.value) < Self.newRetention }
        }
        previous = current
        previousIndex = Dictionary(minimumCapacity: current.count)
        for (i, c) in current.enumerated() { previousIndex[c.id] = i }
        hasSnapshot = true
        let expiries = ghosts.values.map { $0.since.addingTimeInterval(Self.goneRetention) }
            + firstShown.values.map { $0.addingTimeInterval(Self.newRetention) }
        return Result(diff: diff, gone: ghosts.values.map(\.connection).sorted { $0.id < $1.id },
                      newIDs: Set(firstShown.keys), nextExpiry: expiries.min())
    }
}

nonisolated struct MonitorRowCache: Sendable {
    struct Stamp: Equatable, Sendable {
        var grouping: ConnectionGrouping
        var title: String
        var isUndecided: Bool
        var owner: String
        var reputation: ThreatIntelVerdict.Status?
        var rate: RuleRate
        var history: [RuleRate]
        var isGone: Bool
        var isNew: Bool
    }

    private var rows: [String: (stamp: Stamp, row: MonitorRow)] = [:]
    private var kept: [String: (stamp: Stamp, row: MonitorRow)] = [:]
    private(set) var reused = 0
    private(set) var built = 0

    init() {}

    mutating func beginPass() { kept.removeAll(keepingCapacity: true); reused = 0; built = 0 }

    mutating func row(id: String, stamp: Stamp, connectionUnchanged: Bool, build: () -> MonitorRow) -> MonitorRow {
        if let hit = rows[id], hit.stamp == stamp, connectionUnchanged || stamp.isGone {
            kept[id] = hit; reused += 1
            return hit.row
        }
        let row = build()
        kept[id] = (stamp, row); built += 1
        return row
    }

    mutating func finishPass() { rows = kept }
    mutating func reset() { rows.removeAll(); kept.removeAll() }
}
