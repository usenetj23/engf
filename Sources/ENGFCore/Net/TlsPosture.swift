import Foundation

public struct TlsPosture: Sendable, Codable, Hashable {
    public var offersLegacyTLS: Bool
    public var offersTLS13: Bool
    public var offersPostQuantum: Bool
    public var offersECH: Bool

    public init(offersLegacyTLS: Bool, offersTLS13: Bool, offersPostQuantum: Bool, offersECH: Bool) {
        self.offersLegacyTLS = offersLegacyTLS; self.offersTLS13 = offersTLS13
        self.offersPostQuantum = offersPostQuantum; self.offersECH = offersECH
    }

    public static let postQuantumGroups: Set<UInt16> = [0x0200, 0x0201, 0x0202, 0x11E9, 0x11EA, 0x11EB, 0x11EC, 0x11ED, 0x11EE, 0x11EF,
                                                        0x6399, 0x639A]

    private static let legacyVersions: Set<UInt16> = [0x0300, 0x0301, 0x0302]

    public init(_ hello: TlsClientHello) {
        let offered = hello.supportedVersions.isEmpty ? [hello.legacyVersion] : hello.supportedVersions
        offersLegacyTLS = offered.contains(where: Self.legacyVersions.contains)
        offersTLS13 = hello.supportedVersions.contains(0x0304)
        offersPostQuantum = (hello.curves + hello.keyShareGroups).contains(where: Self.postQuantumGroups.contains)
        offersECH = hello.offersECH
    }

    public static func of(_ payload: [UInt8]) -> TlsPosture? {
        TlsFingerprint.clientHello(payload).map(TlsPosture.init)
    }
}

public struct TlsPostureLedger: Sendable {
    public static let retentionDays = 30

    public struct Counts: Sendable, Hashable {
        public var hellos = 0, legacy = 0, tls13 = 0, postQuantum = 0, ech = 0
        public init(hellos: Int = 0, legacy: Int = 0, tls13: Int = 0, postQuantum: Int = 0, ech: Int = 0) {
            self.hellos = hellos; self.legacy = legacy; self.tls13 = tls13; self.postQuantum = postQuantum; self.ech = ech
        }
        mutating func add(_ other: Counts) {
            hellos += other.hellos; legacy += other.legacy; tls13 += other.tls13; postQuantum += other.postQuantum; ech += other.ech
        }
    }

    public struct Row: Sendable, Hashable {
        public var appID: String
        public var day: Int
        public var counts: Counts
        public init(appID: String, day: Int, counts: Counts) { self.appID = appID; self.day = day; self.counts = counts }
    }

    public struct Summary: Sendable, Hashable {
        public var counts: Counts
        public var offersLegacyTLS: Bool { counts.legacy > 0 }
        public var lacksTLS13: Bool { counts.hellos > 0 && counts.tls13 == 0 }
        public var lacksPostQuantum: Bool { counts.hellos > 0 && counts.postQuantum == 0 }
        public var usesECH: Bool { counts.ech > 0 }
        public var isWeak: Bool { offersLegacyTLS || lacksTLS13 }
    }

    private var days: [String: [Int: Counts]] = [:]
    private var dirty: Set<Row.Key> = []

    public init() {}

    public static func day(_ date: Date) -> Int { Int(floor(date.timeIntervalSince1970 / 86_400)) }

    public mutating func record(app appID: String, _ posture: TlsPosture, at date: Date) {
        let day = Self.day(date)
        var cell = days[appID]?[day] ?? Counts()
        cell.add(Counts(hellos: 1, legacy: posture.offersLegacyTLS ? 1 : 0, tls13: posture.offersTLS13 ? 1 : 0,
                        postQuantum: posture.offersPostQuantum ? 1 : 0, ech: posture.offersECH ? 1 : 0))
        days[appID, default: [:]][day] = cell
        dirty.insert(Row.Key(appID: appID, day: day))
    }

    public mutating func load(rows: [Row]) {
        for row in rows { days[row.appID, default: [:]][row.day] = row.counts }
    }

    public var hasDirtyRows: Bool { !dirty.isEmpty }

    public mutating func takeDirty() -> [Row] {
        defer { dirty.removeAll() }
        return dirty.compactMap { key in days[key.appID]?[key.day].map { Row(appID: key.appID, day: key.day, counts: $0) } }
    }

    public mutating func prune(now: Date) {
        let first = Self.day(now) - Self.retentionDays + 1
        for (appID, perDay) in days {
            let kept = perDay.filter { $0.key >= first }
            days[appID] = kept.isEmpty ? nil : kept
        }
    }

    public func summary(for appID: String, now: Date = Date()) -> Summary? {
        let first = Self.day(now) - Self.retentionDays + 1
        var total = Counts()
        for (day, counts) in days[appID] ?? [:] where day >= first { total.add(counts) }
        return total.hellos > 0 ? Summary(counts: total) : nil
    }

    public mutating func removeAll() { days.removeAll(); dirty.removeAll() }
}

extension TlsPostureLedger.Row {
    struct Key: Hashable { var appID: String; var day: Int }
}
