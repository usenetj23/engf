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
        if maxLatencyMilliseconds == nil && maxLossPercent == nil { return "set a latency or a loss threshold" }
        if let ms = maxLatencyMilliseconds, !Self.latencyRange.contains(ms) { return "latency must be between \(Self.latencyRange.lowerBound) and \(Self.latencyRange.upperBound) ms" }
        if let loss = maxLossPercent, !Self.lossRange.contains(loss) { return "loss must be between \(Self.lossRange.lowerBound) and \(Self.lossRange.upperBound) percent" }
        return nil
    }

    public func phrase(primary: String) -> String {
        var limits: [String] = []
        if let ms = maxLatencyMilliseconds { limits.append("latency above \(ms) ms") }
        if let loss = maxLossPercent { limits.append("loss above \(loss) percent") }
        return "when \(primary) is poor (\(limits.joined(separator: " or "))) use \(interface)"
    }
}

public extension Rule {
    var linkFallback: RouteFallback? {
        guard case .interface(let primary)? = routeVia, let fallback = routeFallback, fallback.problem == nil,
              fallback.interface != primary else { return nil }
        return fallback
    }
}
