import Foundation

extension Formatting {
    private static let ageUnits: [(seconds: Int, name: String)] = [(60, "min"), (3600, "h"), (86_400, "d")]

    public static func relativeTime(from date: Date?, to now: Date = Date(), nowLabel: String = "now") -> String {
        guard let date else { return "Never" }
        let elapsed = Int(max(0, now.timeIntervalSince(date)))
        guard let unit = ageUnits.last(where: { elapsed >= $0.seconds }) else { return nowLabel }
        return "\(elapsed / unit.seconds) \(unit.name)"
    }

    public static func shortDate(_ date: Date?, now: Date = Date(), calendar: Calendar = .current) -> String {
        guard let date else { return "Unknown" }
        let thisYear = calendar.isDate(date, equalTo: now, toGranularity: .year)
        let style = Date.VerbatimFormatStyle(
            format: thisYear ? "\(day: .defaultDigits) \(month: .abbreviated)" : "\(day: .defaultDigits) \(month: .abbreviated) \(year: .defaultDigits)",
            locale: Locale(identifier: "en_US_POSIX"), timeZone: calendar.timeZone, calendar: calendar)
        return date.formatted(style)
    }
}
