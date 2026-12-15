import Foundation

public enum FlowOutlierDetector {
    public static let scoreFloor = 0.65
    public static let geoScoreFloor = 0.60
    public static let extremeScoreFloor = 0.60
    public static let extremeDeviation = 8.0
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
        min(maxFlagged, max(1, Int(Double(count) * contamination)))
    }

    public static func detect(vectors: [[Double]], watchlistGeo: [Bool] = []) -> [Outlier] {
        guard vectors.count >= SecurityAlertEngine.mlMinFlows else { return [] }
        var forest = IsolationForest(nTrees: 100, subsample: 256, seed: 0x5EED)
        guard forest.fit(vectors) > 0 else { return [] }
        let population = AnomalyPopulation(vectors: vectors)
        var found: [Outlier] = []
        for (i, v) in vectors.enumerated() {
            let score = forest.score(v)
            guard score >= extremeScoreFloor else { continue }
            let geo = watchlistGeo.indices.contains(i) && watchlistGeo[i]
            if let x = population.worstDeviation(of: v, threshold: extremeDeviation, among: volumeFeatures) {
                found.append(Outlier(index: i, score: score, feature: x.feature, deviation: abs(x.score)))
            } else if score >= (geo ? geoScoreFloor : scoreFloor), let z = population.worstDeviation(of: v) {
                found.append(Outlier(index: i, score: score, feature: z.feature, deviation: abs(z.score)))
            }
        }
        found.sort { ($0.score, $1.index) > ($1.score, $0.index) }
        return Array(found.prefix(budget(count: vectors.count)))
    }
}
