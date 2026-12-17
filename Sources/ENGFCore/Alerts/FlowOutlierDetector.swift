import ENGFRust
import Foundation

public enum FlowOutlierDetector {
    public static let scoreFloor = 0.65
    public static let geoScoreFloor = 0.60
    public static let extremeScoreFloor = 0.60
    public static let extremeDeviation = 8.0
    static let deviation = 3.5
    static let volumeFeatures: Set<Int> = [0, 1, 2, 3, 4, 6]
    public static let maxFlagged = 5
    public static let contamination = 0.01

    public struct Outlier: Sendable, Hashable {
        public var index: Int
        public var score: Double
        public var feature: Int
        public var deviation: Double
    }

    public static func budget(count: Int) -> Int {
        Int(engf_alerts_outlier_budget(max(0, count), contamination, UInt32(maxFlagged)))
    }

    static func limits(most: Int) -> EngfOutlierLimits {
        EngfOutlierLimits(score: scoreFloor, watched_score: geoScoreFloor, extreme_score: extremeScoreFloor, deviation: deviation,
                          extreme_deviation: extremeDeviation, volumes: volumeFeatures.reduce(0) { $0 | 1 << UInt32($1) }, most: UInt32(most))
    }

    public static func detect(vectors: [[Double]], watchlistGeo: [Bool] = []) -> [Outlier] {
        guard vectors.count >= SecurityAlertEngine.mlMinFlows else { return [] }
        let numbers = vectors.flatMap(\.self)
        guard numbers.count == vectors.count * FlowFeatures.names.count, watchlistGeo.isEmpty || watchlistGeo.count == vectors.count else { return [] }
        var limits = limits(most: budget(count: vectors.count))
        let found = [EngfOutlier](unsafeUninitializedCapacity: maxFlagged) { found, count in
            count = watchlistGeo.withUnsafeBufferPointer { engf_outliers(numbers, vectors.count, $0.isEmpty ? nil : $0.baseAddress, &limits, found.baseAddress, maxFlagged) }
        }
        return found.map { Outlier(index: Int($0.index), score: $0.score, feature: Int($0.feature), deviation: $0.deviation) }
    }
}
