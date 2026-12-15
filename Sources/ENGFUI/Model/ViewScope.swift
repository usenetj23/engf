import Foundation
import ENGFCore

nonisolated struct ViewScope: Hashable, Sendable, Codable {
    struct App: Hashable, Sendable, Codable {
        var id: String
        var name: String
    }

    struct Country: Hashable, Sendable, Codable {
        var code: String
        var name: String
    }

    var app: App?
    var country: Country?
    var period: TrafficRange?

    var isActive: Bool { app != nil || country != nil || period != nil }

    static let periods = TrafficRange.monitorRanges


    func matches(appID: String) -> Bool { app.map { $0.id == appID } ?? true }

    func matches(countryCode: String?) -> Bool {
        guard let country else { return true }
        return countryCode.map { $0.caseInsensitiveCompare(country.code) == .orderedSame } ?? false
    }

    func matches(lastSeen: Date, now: Date = Date()) -> Bool {
        guard let period else { return true }
        return lastSeen >= now.addingTimeInterval(-period.duration)
    }

    func matches(_ c: Connection, now: Date = Date()) -> Bool {
        matches(appID: c.app.id) && matches(countryCode: c.endpoint.geo?.countryCode) && matches(lastSeen: c.lastSeen, now: now)
    }

    func matches(_ row: AppTraffic) -> Bool { matches(appID: row.app.id) }
    func matches(_ row: DestinationStat) -> Bool { matches(countryCode: row.countryCode) }
    func matches(_ row: CountryStat) -> Bool { matches(countryCode: row.countryCode) }

    func filter<S: Sequence>(_ list: S, now: Date = Date()) -> [Connection] where S.Element == Connection {
        guard isActive else { return Array(list) }
        return list.filter { matches($0, now: now) }
    }

    func apply(to report: TrafficReport) -> TrafficReport {
        guard isActive else { return report }
        var copy = report
        copy.topApps = report.topApps.filter(matches(_:))
        copy.topDestinations = report.topDestinations.filter(matches(_:))
        copy.countries = report.countries.filter(matches(_:))
        return copy
    }


    func effective(range local: TrafficRange) -> TrafficRange {
        guard let period, period.duration < local.duration else { return local }
        return period
    }

    func limit(of local: TrafficRange?) -> TrafficRange? {
        guard let period else { return nil }
        guard let local else { return period }
        return period.duration < local.duration ? period : nil
    }

    var limitHelp: String {
        guard let period else { return "" }
        return "Filter Everything shows only the \(period.title.lowercased()). Clear the filter to choose a range here."
    }

    enum AppChoice: Equatable {
        case any
        case only(String)
        case none
    }

    func effective(appID local: String?) -> AppChoice {
        switch (local, app?.id) {
        case (nil, nil): .any
        case (let one?, nil), (nil, let one?): .only(one)
        case (let a?, let b?): a == b ? .only(a) : .none
        }
    }


    var summary: String {
        [app?.name, country?.name, period.map { $0.title.lowercased() }].compactMap { $0 }.joined(separator: ", ")
    }

    func subtitle(_ base: String) -> String {
        guard isActive else { return base }
        return base.isEmpty ? "Filtered: \(summary)" : "\(base), filtered: \(summary)"
    }
}

extension ViewScope {
    func notBefore(now: Date = Date()) -> Date? { period.map { now.addingTimeInterval(-$0.duration) } }
}

extension LogQuery {
    static let matchesNothing = "\u{7}"

    func applying(_ scope: ViewScope) -> LogQuery {
        var result = self
        if let app = scope.app { result = result.narrowing(.application, to: app.name) }
        if let country = scope.country { result = result.narrowing(.country, to: country.code) }
        return result
    }

    private func narrowing(_ field: LogField, to value: String) -> LogQuery {
        let own = values(of: field)
        return filtering(field, to: own.isEmpty || own.contains(value) ? value : Self.matchesNothing)
    }
}
