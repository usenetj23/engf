import Foundation
import ENGFCore

nonisolated struct MonitorSnapshotTracker: Sendable {
    static let goneRetention: TimeInterval = 10
    static let newRetention: TimeInterval = 3

    struct Result: Sendable {
        var gone: [SharedConnection] = []
        var newKeys: Set<UInt64> = []
        var nextExpiry: Date?
    }

    private var previous: ConnectionList = []
    private var known: [UInt64: Int] = [:]
    private var pass = 0
    private var ghosts: [UInt64: (connection: SharedConnection, since: Date)] = [:]
    private var firstShown: [UInt64: Date] = [:]

    init() {}

    mutating func reset() { self = MonitorSnapshotTracker() }

    mutating func advance(to current: ConnectionList, now: Date) -> Result {
        pass += 1
        var stayed = 0
        for i in current.indices {
            let key = current.shared(at: i).key
            if let at = known.index(forKey: key) {
                known.values[at] = pass
                stayed += 1
            } else {
                known[key] = pass
                ghosts[key] = nil
                if pass > 1 { firstShown[key] = now }
            }
        }
        if stayed < previous.count {
            for i in previous.indices {
                let connection = previous.shared(at: i)
                guard known[connection.key] != pass else { continue }
                known[connection.key] = nil
                firstShown[connection.key] = nil
                ghosts[connection.key] = (connection, now)
            }
        }
        previous = current
        if !ghosts.isEmpty { ghosts = ghosts.filter { now.timeIntervalSince($0.value.since) < Self.goneRetention } }
        if !firstShown.isEmpty { firstShown = firstShown.filter { now.timeIntervalSince($0.value) < Self.newRetention } }
        let expiries = ghosts.values.map { $0.since.addingTimeInterval(Self.goneRetention) }
            + firstShown.values.map { $0.addingTimeInterval(Self.newRetention) }
        return Result(gone: ghosts.values.map(\.connection).sorted { $0.key < $1.key }, newKeys: Set(firstShown.keys), nextExpiry: expiries.min())
    }
}

nonisolated struct MonitorRowCache {
    struct Entry {
        var row: MonitorRow
        var numbers: RowArrangement.Row
        fileprivate var pass = 0
    }

    private var entries: [UInt64: Entry] = [:]
    private var pass = 0
    private(set) var reused = 0
    private(set) var built = 0

    private(set) var groups = Numbers<String>()
    private var places = Numbers<GroupLocation.CityKey>()

    struct Numbers<Value: Hashable> {
        private(set) var values: [Value] = []
        private var numbers: [Value: UInt32] = [:]
        mutating func number(of value: Value) -> UInt32 {
            if let known = numbers[value] { return known }
            let number = UInt32(values.count)
            values.append(value)
            numbers[value] = number
            return number
        }
    }

    init() {}

    mutating func number(ofGroup group: String) -> UInt32 { groups.number(of: group) }

    func row(_ key: UInt64) -> MonitorRow? { entries[key]?.row }

    mutating func beginPass() { pass += 1; reused = 0; built = 0 }

    mutating func entry(_ key: UInt64, isCurrent: (MonitorRow) -> Bool, build: (inout MonitorRowCache) -> Entry) -> Entry {
        if let at = entries.index(forKey: key), isCurrent(entries.values[at].row) {
            entries.values[at].pass = pass
            reused += 1
            return entries.values[at]
        }
        var entry = build(&self)
        entry.pass = pass
        entries[key] = entry
        built += 1
        return entry
    }

    mutating func finishPass() {
        if entries.count > reused + built { entries = entries.filter { $0.value.pass == pass } }
    }

    mutating func reset() { self = MonitorRowCache() }

    mutating func numbers(of connection: SharedConnection, group: String, isUndecided: Bool, rate: RuleRate, moved: MonitorRow.Moved?) -> RowArrangement.Row {
        let geo = connection.connection.endpoint.geo
        var flags = RowArrangement.Flags.connection
        if connection.connection.isDenied { flags.insert(.denied) } else if connection.connection.verdict.wouldHave == .deny { flags.insert(.wouldDeny) }
        if connection.connection.isLive { flags.insert(.live) }
        if isUndecided { flags.insert(.undecided) }
        if let geo {
            if geo.hasCity { flags.insert(.city) }
            if !geo.isLocal, geo.countryCode != "??" { flags.insert(.countryFlag) }
        }
        return RowArrangement.Row(
            key: connection.storedKey, value: 0, last: connection.connection.lastSeen.timeIntervalSinceReferenceDate, sent: moved?.sent ?? connection.connection.bytesSent,
            received: moved?.received ?? connection.connection.bytesReceived, up: rate.up, down: rate.down, group: groups.number(of: group),
            country: geo.map { RowArrangement.number(ofCountry: $0.countryCode) } ?? RowArrangement.none,
            place: geo.map { places.number(of: GroupLocation.CityKey($0)) } ?? RowArrangement.none, flags: flags.rawValue)
    }
}
