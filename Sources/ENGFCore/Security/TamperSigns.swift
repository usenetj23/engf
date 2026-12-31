import Foundation

public struct FailedUnlockTally: Sendable, Equatable {
    public static let failedEvent = "unlock failed"
    public static let succeededEvent = "unlock"

    public private(set) var count = 0
    public private(set) var first: Date?
    public private(set) var last: Date?

    public init() {}

    public mutating func recordFailure(at date: Date) {
        count += 1
        if first == nil { first = date }
        last = date
    }

    public mutating func recordSuccess() { self = FailedUnlockTally() }

    public static func replay(_ records: [AuditLog.Record]) -> FailedUnlockTally {
        var tally = FailedUnlockTally()
        for record in records {
            if record.event == succeededEvent { break }
            guard record.event == failedEvent else { continue }
            tally.count += 1
            tally.first = record.time
            if tally.last == nil { tally.last = record.time }
        }
        return tally
    }
}

public struct ConfigurationChange: Sendable, Equatable {
    public enum Kind: String, Sendable, CaseIterable {
        case rules, settings, profiles

        public var title: String {
            switch self {
            case .rules: tr("Rules")
            case .settings: tr("Settings")
            case .profiles: tr("Profiles")
            }
        }
    }

    public static let event = "configuration change"

    public var kind: Kind
    public var time: Date

    public init(kind: Kind, time: Date) { self.kind = kind; self.time = time }

    public static let ruleEvents: Set<String> = ["rule added", "rule changed", "rule removed"]

    public static func last(in records: [AuditLog.Record]) -> ConfigurationChange? {
        for record in records {
            if ruleEvents.contains(record.event) { return ConfigurationChange(kind: .rules, time: record.time) }
            if record.event == event, let kind = Kind(rawValue: record.detail) { return ConfigurationChange(kind: kind, time: record.time) }
        }
        return nil
    }
}
