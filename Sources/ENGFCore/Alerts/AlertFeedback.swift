import Foundation


public struct AlertMark: Sendable, Hashable, Identifiable {
    public var kind: String
    public var entity: String
    public var count: Int
    public var firstMarkedAt: Date
    public var lastMarkedAt: Date

    public var id: String { AlertFeedbackLedger.key(kind: kind, entity: entity) }

    public init(kind: String, entity: String, count: Int = 1, firstMarkedAt: Date, lastMarkedAt: Date) {
        self.kind = kind
        self.entity = entity
        self.count = count
        self.firstMarkedAt = firstMarkedAt
        self.lastMarkedAt = lastMarkedAt
    }
}

public struct AlertFeedbackLedger: Sendable {
    public static let suppressAfter = 3
    public static let currentVersion = 1
    public static let markLifetime: TimeInterval = 30 * 86_400

    public var version: Int = AlertFeedbackLedger.currentVersion
    public private(set) var marks: [String: AlertMark] = [:]

    public init() {}

    init(version: Int, marks: [String: AlertMark]) { self.version = version; self.marks = marks }

    public static func key(kind: String, entity: String) -> String { "\(kind)|\(entity)" }

    public func count(kind: SecurityAlertKind, entity: String) -> Int {
        count(kind: kind.rawValue, entity: entity)
    }

    public func count(kind: String, entity: String) -> Int {
        marks[Self.key(kind: kind, entity: entity)]?.count ?? 0
    }

    @discardableResult
    public mutating func mark(_ alert: SecurityAlert, at date: Date) -> AlertMark {
        let key = Self.key(kind: alert.kind.rawValue, entity: alert.entity)
        var entry = marks[key] ?? AlertMark(kind: alert.kind.rawValue, entity: alert.entity,
                                            count: 0, firstMarkedAt: date, lastMarkedAt: date)
        entry.count += 1
        entry.lastMarkedAt = date
        marks[key] = entry
        return entry
    }

    public mutating func unmark(kind: String, entity: String) {
        marks.removeValue(forKey: Self.key(kind: kind, entity: entity))
    }

    public mutating func unmark(_ alert: SecurityAlert) {
        unmark(kind: alert.kind.rawValue, entity: alert.entity)
    }

    public func isSuppressed(kind: SecurityAlertKind, entity: String) -> Bool {
        count(kind: kind, entity: entity) >= Self.suppressAfter
    }

    public var sortedMarks: [AlertMark] {
        marks.values.sorted { ($0.lastMarkedAt, $0.count) > ($1.lastMarkedAt, $1.count) }
    }

    @discardableResult
    public mutating func prune(before cutoff: Date) -> Int {
        let before = marks.count
        marks = marks.filter { $0.value.lastMarkedAt >= cutoff }
        return before - marks.count
    }
}


public struct AlertFatigue: Sendable, Equatable {
    public struct KindCount: Sendable, Identifiable, Hashable {
        public var id: String { rawValue }
        public var rawValue: String
        public var title: String
        public var count: Int
    }

    public var perKind: [KindCount] = []
    public var total = 0
    public var medianPerHour = 0.0
    public var p90PerHour = 0.0
    public var fatiguedKinds: [KindCount] = []

    public init() {}

    public static func analyze(alerts: [SecurityAlert], now: Date, window: TimeInterval = 86_400) -> AlertFatigue {
        var fatigue = AlertFatigue()
        guard var block = FindingCore.ask(.fatigue, { wire in
            wire.time(now); wire.number(window.bitPattern)
            wire.list(alerts) { $0.byte($1.kind.wireCode); $0.time($1.occurredAt) }
        }) else { return fatigue }
        fatigue.total = block.count()
        fatigue.medianPerHour = block.double()
        fatigue.p90PerHour = block.double()
        let kinds = block.list { block -> (count: KindCount, isTiring: Bool) in
            let kind = SecurityAlertKind(wireCode: block.number()) ?? .custom
            return (KindCount(rawValue: kind.rawValue, title: kind.title, count: block.count()), block.flag())
        }
        fatigue.perKind = kinds.map(\.count)
        fatigue.fatiguedKinds = kinds.filter(\.isTiring).map(\.count)
        return fatigue
    }
}
