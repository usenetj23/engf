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

    public func isActive(at date: Date, calendar: Calendar = .current) -> Bool {
        let parts = calendar.dateComponents([.weekday, .hour, .minute], from: date)
        guard let weekday = parts.weekday, let hour = parts.hour, let minute = parts.minute else { return false }
        let now = hour * 60 + minute
        let yesterday = weekday == 1 ? 7 : weekday - 1
        let today = weekdays.isEmpty || weekdays.contains(weekday)
        let before = weekdays.isEmpty || weekdays.contains(yesterday)
        guard !windows.isEmpty else { return today }
        return windows.contains { w in
            guard w.isValid else { return false }
            if w.start < w.end { return today && now >= w.start && now < w.end }
            return (today && now >= w.start) || (before && now < w.end)
        }
    }

    public static func clock(_ minutes: Int) -> String { String(format: "%02d:%02d", minutes / 60 % 24, minutes % 60) }

    public func summary(calendar: Calendar = .current) -> String {
        let symbols = calendar.shortWeekdaySymbols
        let order = (0..<7).map { (calendar.firstWeekday - 1 + $0) % 7 + 1 }
        var parts: [String] = []
        parts.append(weekdays.isEmpty || weekdays.count == 7 ? "Every day" : order.filter(weekdays.contains).map { symbols[$0 - 1] }.joined(separator: ", "))
        if !windows.isEmpty { parts.append(windows.map { "\(Self.clock($0.start)) to \(Self.clock($0.end))" }.joined(separator: ", ")) }
        return parts.joined(separator: ", ")
    }
}
