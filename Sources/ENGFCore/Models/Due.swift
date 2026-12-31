import ENGFRust
import Foundation

public enum Due {
    public static func isDue(_ last: Date?, every wait: TimeInterval, now: Date) -> Bool {
        engf_is_due(last?.timeIntervalSinceReferenceDate ?? .nan, wait, now.timeIntervalSinceReferenceDate)
    }

    public static func isAhead(_ date: Date, now: Date) -> Bool {
        engf_is_ahead(date.timeIntervalSinceReferenceDate, now.timeIntervalSinceReferenceDate)
    }

    public static func isRecent(_ date: Date, within span: TimeInterval, now: Date) -> Bool {
        engf_is_recent(date.timeIntervalSinceReferenceDate, span, now.timeIntervalSinceReferenceDate)
    }
}

public struct SecondWork: OptionSet, Sendable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let schedules = SecondWork(rawValue: 1)
    public static let windows = SecondWork(rawValue: 2)
    public static let menuBarItem = SecondWork(rawValue: 4)
    public static let save = SecondWork(rawValue: 8)
    public static let minute = SecondWork(rawValue: 16)

    public static let unseenSeconds = Int(engf_unseen_seconds())

    public static func at(_ second: Int, showsWindow: Bool, itemSeconds: Int) -> SecondWork {
        SecondWork(rawValue: engf_second_work(UInt64(max(0, second)), showsWindow, UInt64(max(1, itemSeconds))))
    }
}
