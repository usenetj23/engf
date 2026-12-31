import Foundation

public enum TrafficResolution: Int, Sendable, Codable, CaseIterable {
    case tenSeconds = 10, minute = 60, hour = 3600, day = 86400

    public static let minimumPoints = 7

    public static func coarsest(fitting span: TimeInterval) -> TrafficResolution {
        let widest = span / Double(minimumPoints)
        return allCases.last { Double($0.rawValue) <= widest } ?? .tenSeconds
    }
}

public enum TrafficRange: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case m5, m15, h1, h24, d7, d30, m12

    public static let monitorRanges: [TrafficRange] = [.m5, .h1, .h24, .d7, .d30, .m12]

    public var id: String { rawValue }
    public var label: String {
        switch self {
        case .m5: tr("5m")
        case .m15: tr("15m")
        case .h1: tr("1h")
        case .h24: tr("24h")
        case .d7: tr("7d")
        case .d30: tr("30d")
        case .m12: tr("1y")
        }
    }
    public var title: String {
        switch self {
        case .m5: tr("Last 5 minutes")
        case .m15: tr("Last 15 minutes")
        case .h1: tr("Last hour")
        case .h24: tr("Last 24 hours")
        case .d7: tr("Last 7 days")
        case .d30: tr("Last 30 days")
        case .m12: tr("Last 12 months")
        }
    }
    public var phrase: String {
        switch self {
        case .m5: tr("last 5 minutes")
        case .m15: tr("last 15 minutes")
        case .h1: tr("last hour")
        case .h24: tr("last 24 hours")
        case .d7: tr("last 7 days")
        case .d30: tr("last 30 days")
        case .m12: tr("last 12 months")
        }
    }
    public var duration: TimeInterval {
        switch self {
        case .m5: 300
        case .m15: 900
        case .h1: 3600
        case .h24: 86_400
        case .d7: 604_800
        case .d30: 2_592_000
        case .m12: 31_536_000
        }
    }
    public var resolution: TrafficResolution { .coarsest(fitting: duration) }
}

public struct TrafficSample: Sendable, Codable, Hashable, Identifiable {
    public var bucketStart: Date
    public var bytesIn: UInt64
    public var bytesOut: UInt64
    public var connections: Int
    public var denied: Int

    public var id: Date { bucketStart }

    public init(bucketStart: Date, bytesIn: UInt64 = 0, bytesOut: UInt64 = 0, connections: Int = 0, denied: Int = 0) {
        self.bucketStart = bucketStart
        (self.bytesIn, self.bytesOut, self.connections, self.denied) = (bytesIn, bytesOut, connections, denied)
    }
}

public struct TrafficTotals: Sendable, Hashable, Codable {
    public var bytesIn: UInt64 = 0
    public var bytesOut: UInt64 = 0
    public var connections: Int = 0
    public var denied: Int = 0

    public init(bytesIn: UInt64 = 0, bytesOut: UInt64 = 0, connections: Int = 0, denied: Int = 0) {
        (self.bytesIn, self.bytesOut, self.connections, self.denied) = (bytesIn, bytesOut, connections, denied)
    }
}

public struct AppTraffic: Sendable, Hashable, Identifiable {
    public var app: AppIdentity
    public var bytesIn: UInt64
    public var bytesOut: UInt64

    public var id: String { app.id }
    public var total: UInt64 { bytesIn + bytesOut }

    public init(app: AppIdentity, bytesIn: UInt64, bytesOut: UInt64) { (self.app, self.bytesIn, self.bytesOut) = (app, bytesIn, bytesOut) }
}

public struct DestinationStat: Sendable, Hashable, Identifiable {
    public var host: String
    public var countryCode: String
    public var connections: Int
    public var denied: Bool

    public var id: String { host }

    public init(host: String, countryCode: String, connections: Int, denied: Bool) {
        (self.host, self.countryCode, self.connections, self.denied) = (host, countryCode, connections, denied)
    }
}

public struct CountryStat: Sendable, Hashable, Identifiable {
    public var countryCode: String
    public var country: String
    public var connections: Int
    public var denied: Int
    public var bytes: UInt64

    public var id: String { countryCode }

    public init(countryCode: String, country: String, connections: Int, denied: Int, bytes: UInt64) {
        (self.countryCode, self.country) = (countryCode, country)
        (self.connections, self.denied, self.bytes) = (connections, denied, bytes)
    }
}

public struct TrafficReport: Sendable, Hashable {
    public var range: TrafficRange
    public var appID: String?
    public var samples: [TrafficSample]
    public var totals: TrafficTotals
    public var topApps: [AppTraffic]
    public var topDestinations: [DestinationStat]
    public var countries: [CountryStat]

    public init(range: TrafficRange, appID: String?, samples: [TrafficSample] = [], totals: TrafficTotals = TrafficTotals(),
                topApps: [AppTraffic] = [], topDestinations: [DestinationStat] = [], countries: [CountryStat] = []) {
        (self.range, self.appID, self.samples, self.totals) = (range, appID, samples, totals)
        (self.topApps, self.topDestinations, self.countries) = (topApps, topDestinations, countries)
    }

    public static func empty(_ range: TrafficRange, appID: String? = nil) -> TrafficReport { TrafficReport(range: range, appID: appID) }
}
