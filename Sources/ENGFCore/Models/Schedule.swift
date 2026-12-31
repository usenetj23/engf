import ENGFRust
import Foundation

public struct Schedule: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var weekdays: Set<Int>
    public var windows: [Window]

    public struct Window: Sendable, Codable, Hashable {
        public var start: Int
        public var end: Int

        public init(start: Int, end: Int) { self.start = start; self.end = end }

        public var isValid: Bool { (0..<1440).contains(start) && (0...1440).contains(end) && start != end }
    }

    public init(id: UUID = UUID(), name: String, weekdays: Set<Int> = [], windows: [Window] = []) {
        self.id = id; self.name = name; self.weekdays = weekdays; self.windows = windows
    }

    public var isWellFormed: Bool {
        weekdays.allSatisfy((1...7).contains) && windows.count <= 24 && windows.allSatisfy(\.isValid)
    }

    struct Clock { let weekday: UInt8, minute: UInt16 }

    static func clock(at date: Date, calendar: Calendar = .current) -> Clock? {
        let parts = calendar.dateComponents([.weekday, .hour, .minute], from: date)
        guard let weekday = parts.weekday, let hour = parts.hour, let minute = parts.minute else { return nil }
        return Clock(weekday: UInt8(clamping: weekday), minute: UInt16(clamping: hour * 60 + minute))
    }

    static func clock(at date: Date, in zone: TimeZone) -> Clock? {
        var calendar = Calendar.current
        calendar.timeZone = zone
        return clock(at: date, calendar: calendar)
    }

    @discardableResult
    public static func readTimeZone() -> TimeZone {
        NSTimeZone.resetSystemTimeZone()
        return .current
    }

    public func isActive(at date: Date, calendar: Calendar = .current) -> Bool { isActive(at: Self.clock(at: date, calendar: calendar)) }

    func isActive(at clock: Clock?) -> Bool {
        guard let clock else { return false }
        return RuleWire.written { $0.schedule(self) }.read { engf_schedule_is_open($0, $1, clock.weekday, clock.minute) }
    }

    public static func clock(_ minutes: Int) -> String { String(format: "%02d:%02d", minutes / 60 % 24, minutes % 60) }

    public func summary(calendar: Calendar = .current) -> String {
        let symbols = Self.shortWeekdays(calendar)
        let order = (0..<7).map { (calendar.firstWeekday - 1 + $0) % 7 + 1 }
        var parts: [String] = []
        parts.append(weekdays.isEmpty || weekdays.count == 7 ? tr("Every day") : order.filter(weekdays.contains).map { symbols[$0 - 1] }.joined(separator: ", "))
        if !windows.isEmpty { parts.append(windows.map { tr("\(Self.clock($0.start)) to \(Self.clock($0.end))") }.joined(separator: ", ")) }
        return parts.joined(separator: ", ")
    }

    private static func shortWeekdays(_ calendar: Calendar) -> [String] {
        guard !Localization.language.hasPrefix("en") else { return calendar.shortWeekdaySymbols }
        var translated = calendar
        translated.locale = Localization.locale
        return translated.shortWeekdaySymbols
    }
}
