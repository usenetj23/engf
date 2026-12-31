import Foundation

extension Formatting {

    public static func relativeTime(from date: Date?, to now: Date = Date(), nowLabel: String? = nil) -> String {
        guard let date else { return tr("Never") }
        let elapsed = Int(max(0, now.timeIntervalSince(date)))
        if elapsed >= 86_400 { return tr("\(elapsed / 86_400) d") }
        if elapsed >= 3600 { return tr("\(elapsed / 3600) h") }
        return elapsed >= 60 ? tr("\(elapsed / 60) min") : nowLabel ?? tr("now")
    }

    public static func shortDate(_ date: Date?, now: Date = Date(), calendar: Calendar = .current) -> String {
        guard let date else { return tr("Unknown") }
        let thisYear = calendar.isDate(date, equalTo: now, toGranularity: .year)
        let style = Date.VerbatimFormatStyle(
            format: thisYear ? "\(day: .defaultDigits) \(month: .abbreviated)" : "\(day: .defaultDigits) \(month: .abbreviated) \(year: .defaultDigits)",
            locale: Localization.locale, timeZone: calendar.timeZone, calendar: calendar)
        return date.formatted(style)
    }
}
