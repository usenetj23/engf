import Foundation

public struct LatencySummary: Sendable, Equatable {
    public let samples: [Double]
    public let failures: Int

    public init(samples: [Double], failures: Int) {
        self.samples = samples
        self.failures = max(0, failures)
    }

    public static let empty = LatencySummary(samples: [], failures: 0)

    public var attempts: Int { samples.count + failures }

    public var minimum: Double? { samples.min() }
    public var worst: Double? { samples.max() }
    public var average: Double? { samples.isEmpty ? nil : samples.reduce(0, +) / Double(samples.count) }

    public var median: Double? {
        guard !samples.isEmpty else { return nil }
        let sorted = samples.sorted()
        let middle = sorted.count / 2
        return sorted.count.isMultiple(of: 2) ? (sorted[middle - 1] + sorted[middle]) / 2 : sorted[middle]
    }

    public func percentile(_ fraction: Double) -> Double? {
        guard !samples.isEmpty else { return nil }
        let sorted = samples.sorted()
        let rank = Int((min(max(fraction, 0), 1) * Double(sorted.count)).rounded(.up))
        return sorted[min(max(rank, 1), sorted.count) - 1]
    }

    public var jitter: Double? {
        guard samples.count >= 2 else { return nil }
        let differences = zip(samples, samples.dropFirst()).map { abs($1 - $0) }
        return differences.reduce(0, +) / Double(differences.count)
    }

    public var lossPercent: Double? {
        attempts == 0 ? nil : Double(failures) / Double(attempts) * 100
    }

    public func adding(sample: Double) -> LatencySummary { LatencySummary(samples: samples + [sample], failures: failures) }
    public func addingFailure() -> LatencySummary { LatencySummary(samples: samples, failures: failures + 1) }
}

public enum LatencyFormat {
    public static func milliseconds(_ value: Double?) -> String {
        guard let value else { return "-" }
        return value < 100 ? String(format: "%.1f ms", value) : String(format: "%.0f ms", value)
    }

    public static func percent(_ value: Double?) -> String {
        guard let value else { return "-" }
        return value == value.rounded() ? String(format: "%.0f%%", value) : String(format: "%.1f%%", value)
    }
}
