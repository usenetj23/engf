import Foundation

public enum ComparisonPeriod: String, Sendable, Codable, CaseIterable, Identifiable, Hashable {
    case day, week, month
    public var id: String { rawValue }
    public var title: String { switch self { case .day: tr("Day"); case .week: tr("Week"); case .month: tr("Month") } }
    public var heading: String { switch self { case .day: tr("Last 24 hours"); case .week: tr("Last 7 days"); case .month: tr("Last 30 days") } }
    public var days: Int { switch self { case .day: 1; case .week: 7; case .month: 30 } }

    public struct Windows: Sendable, Hashable {
        public var current: DateInterval
        public var previous: DateInterval
        public var resolution: TrafficResolution
    }

    public func windows(now: Date, calendar: Calendar = .current) -> Windows {
        switch self {
        case .day:
            let end = Date(timeIntervalSince1970: TimeInterval(TrafficLedger.bucketStart(now, .hour, calendar: calendar) + 3600))
            let day: TimeInterval = 86_400
            return Windows(current: DateInterval(start: end.addingTimeInterval(-day), end: end),
                           previous: DateInterval(start: end.addingTimeInterval(-2 * day), end: end.addingTimeInterval(-day)),
                           resolution: .hour)
        case .week, .month:
            let today = calendar.startOfDay(for: now)
            let end = calendar.date(byAdding: .day, value: 1, to: today) ?? today
            let start = calendar.date(byAdding: .day, value: -days, to: end) ?? end
            let before = calendar.date(byAdding: .day, value: -2 * days, to: end) ?? start
            return Windows(current: DateInterval(start: start, end: end), previous: DateInterval(start: before, end: start), resolution: .day)
        }
    }
}

public enum ReportSchedule: String, Sendable, Codable, CaseIterable, Identifiable, Hashable {
    case off, daily, weekly
    public var id: String { rawValue }
    public var title: String { switch self { case .off: tr("Off"); case .daily: tr("Daily"); case .weekly: tr("Weekly") } }
    public var period: ComparisonPeriod? { switch self { case .off: nil; case .daily: .day; case .weekly: .week } }

    public func isDue(lastRun: Date?, now: Date, calendar: Calendar = .current) -> Bool {
        guard let period else { return false }
        guard let lastRun else { return true }
        let last = calendar.startOfDay(for: lastRun), today = calendar.startOfDay(for: now)
        guard let next = calendar.date(byAdding: .day, value: period.days, to: last) else { return true }
        return today >= next || lastRun > now.addingTimeInterval(86_400)
    }
}

public enum ReportPaper: Sendable, Hashable {
    case a4, letter
    public var size: CGSize { self == .a4 ? CGSize(width: 595, height: 842) : CGSize(width: 612, height: 792) }

    private static let letterRegions: Set<String> = ["US", "CA", "MX", "CL", "CO", "VE", "PH", "CR", "GT", "PA", "DO", "SV", "NI", "HN", "BZ", "PR"]
    public static func forLocale(_ locale: Locale = .current) -> ReportPaper {
        guard let region = locale.region?.identifier else { return .a4 }
        return letterRegions.contains(region) ? .letter : .a4
    }
}
