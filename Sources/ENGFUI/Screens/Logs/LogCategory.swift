import Foundation
import ENGFCore

public enum LogCategory: String, CaseIterable, Identifiable, Hashable, Sendable {
    case all, connections, blocked, routing, inspection, dns, alerts, configuration

    public var id: String { rawValue }

    var title: String {
        switch self {
        case .all: tr("All")
        case .connections: tr("Network Traffic")
        case .blocked: tr("Blocked")
        case .routing: tr("Routing")
        case .inspection: tr("Inspection")
        case .dns: "DNS"
        case .alerts: tr("Alarms")
        case .configuration: tr("Configuration")
        }
    }

    var symbol: String {
        switch self {
        case .all: "list.bullet.rectangle"
        case .connections: "arrow.left.arrow.right"
        case .blocked: "hand.raised"
        case .routing: "arrow.triangle.branch"
        case .inspection: "magnifyingglass"
        case .dns: "network"
        case .alerts: "bell"
        case .configuration: "gearshape"
        }
    }

    var connectionPreset: LogQuery? {
        switch self {
        case .connections: LogQuery()
        case .blocked: LogQuery(action: .deny)
        case .routing: LogQuery(routed: true)
        default: nil
        }
    }

    var searchPrompt: String {
        switch self {
        case .connections, .blocked, .routing: tr("Apps, hosts, countries, ports…")
        case .dns: tr("Name or application")
        default: tr("Search")
        }
    }

    func isShown(features: FeatureAvailability) -> Bool {
        switch self {
        case .routing: features.routing
        case .inspection: features.inspection
        default: true
        }
    }

    static func listed(features: FeatureAvailability, current: LogCategory?) -> [LogCategory] {
        allCases.filter { $0.isShown(features: features) || $0 == current }
    }

    var usesRange: Bool { self != .dns }
}

enum LogRange: String, CaseIterable, Hashable {
    case hour = "Last Hour", day = "Last 24 Hours", week = "Last 7 Days", all = "All", custom = "Custom"

    var title: String {
        switch self {
        case .hour: tr("Last Hour")
        case .day: tr("Last 24 Hours")
        case .week: tr("Last 7 Days")
        case .all: tr("All")
        case .custom: tr("Custom")
        }
    }

    var seconds: TimeInterval? {
        switch self {
        case .hour: 3600
        case .day: 86_400
        case .week: 7 * 86_400
        case .all, .custom: nil
        }
    }
}

struct LogScope: Hashable {
    var range = LogRange.hour
    var span = TimeSpan.interval(from: Date().addingTimeInterval(-3600), to: Date())
    var search = ""
    var refresh = 0

    var interval: (since: Date, until: Date) {
        if range == .custom { return (span.start, span.end) }
        return (range.seconds.map { Date().addingTimeInterval(-$0) } ?? .distantPast, .distantFuture)
    }

    var rangeText: String { range == .custom ? TimeSpan.text(span) : range.title }
}
