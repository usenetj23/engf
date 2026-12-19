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

    private static let details: [TrafficRange: (label: String, title: String, seconds: TimeInterval)] = [
        .m5: ("5m", "Last 5 minutes", 300),
        .m15: ("15m", "Last 15 minutes", 900),
        .h1: ("1h", "Last hour", 3600),
        .h24: ("24h", "Last 24 hours", 86_400),
        .d7: ("7d", "Last 7 days", 604_800),
        .d30: ("30d", "Last 30 days", 2_592_000),
        .m12: ("1y", "Last 12 months", 31_536_000),
    ]

    public var id: String { rawValue }
    public var label: String { Self.details[self]?.label ?? rawValue }
    public var title: String { Self.details[self]?.title ?? rawValue }
    public var duration: TimeInterval { Self.details[self]?.seconds ?? 0 }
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
