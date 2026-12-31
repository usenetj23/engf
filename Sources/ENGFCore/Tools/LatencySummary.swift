import ENGFRust

public struct LatencySummary: Sendable, Equatable {
    public let samples: [Double]
    public let failures: Int

    public let minimum: Double?
    public let worst: Double?
    public let average: Double?
    public let median: Double?
    public let jitter: Double?
    public let lossPercent: Double?

    public init(samples: [Double], failures: Int) {
        self.samples = samples
        self.failures = max(0, failures)
        let found = engf_latency(samples, samples.count, self.failures)
        let figure = { (value: Double) in value.isNaN ? nil : value }
        (minimum, worst, average) = (figure(found.minimum), figure(found.worst), figure(found.average))
        (median, jitter, lossPercent) = (figure(found.median), figure(found.jitter), figure(found.loss))
    }

    public static let empty = LatencySummary(samples: [], failures: 0)

    public var attempts: Int { samples.count + failures }

    public func adding(sample: Double) -> LatencySummary { LatencySummary(samples: samples + [sample], failures: failures) }
    public func addingFailure() -> LatencySummary { LatencySummary(samples: samples, failures: failures + 1) }
}

public enum LatencyFormat {
    public static func milliseconds(_ value: Double?) -> String {
        guard let value else { return "-" }
        return value < 100 ? Formatting.decimal(value, digits: 1) + " ms" : Formatting.decimal(value, digits: 0) + " ms"
    }

    public static func percent(_ value: Double?) -> String {
        guard let value else { return "-" }
        return value == value.rounded() ? Formatting.decimal(value, digits: 0) + "%" : Formatting.decimal(value, digits: 1) + "%"
    }
}
