import Foundation

public struct RouteFallback: Sendable, Hashable, Codable {
    public var interface: String
    public var maxLatencyMilliseconds: Int?
    public var maxLossPercent: Int?

    public static let defaultLatencyMilliseconds = 150
    public static let defaultLossPercent = 20
    public static let latencyRange = 10...5_000
    public static let lossRange = 1...99

    public init(interface: String, maxLatencyMilliseconds: Int? = defaultLatencyMilliseconds, maxLossPercent: Int? = defaultLossPercent) {
        self.interface = interface
        self.maxLatencyMilliseconds = maxLatencyMilliseconds
        self.maxLossPercent = maxLossPercent
    }

    public var problem: String? {
        if let issue = RouteTarget.interface(name: interface).problem { return issue }
        if maxLatencyMilliseconds == nil && maxLossPercent == nil { return tr("set a latency or a loss threshold") }
        if let ms = maxLatencyMilliseconds, !Self.latencyRange.contains(ms) { return tr("latency must be between \(String(Self.latencyRange.lowerBound)) and \(String(Self.latencyRange.upperBound)) ms") }
        if let loss = maxLossPercent, !Self.lossRange.contains(loss) { return tr("loss must be between \(Self.lossRange.lowerBound) and \(Self.lossRange.upperBound) percent") }
        return nil
    }

    public func phrase(primary: String) -> String {
        switch (maxLatencyMilliseconds.map(String.init), maxLossPercent) {
        case (let ms?, let loss?): tr("when \(primary) is poor (latency above \(ms) ms or loss above \(loss) percent) use \(interface)")
        case (let ms?, nil): tr("when \(primary) is poor (latency above \(ms) ms) use \(interface)")
        case (nil, let loss?): tr("when \(primary) is poor (loss above \(loss) percent) use \(interface)")
        case (nil, nil): tr("when \(primary) is poor use \(interface)")
        }
    }
}

public extension Rule {
    var linkFallback: RouteFallback? {
        guard case .interface(let primary)? = routeVia, let fallback = routeFallback, fallback.problem == nil,
              fallback.interface != primary else { return nil }
        return fallback
    }
}
