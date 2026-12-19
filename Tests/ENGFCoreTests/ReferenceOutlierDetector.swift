import Foundation
@testable import ENGFCore



struct SplitMix64: Sendable {
    var state: UInt64

    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    mutating func nextUnitDouble() -> Double { Double(next() >> 11) / Double(1 << 53) }

    mutating func nextInt(below bound: Int) -> Int {
        precondition(bound > 0, "nextInt(below:) needs a positive bound")
        let limit = UInt64(bound)
        let ceiling = UInt64.max - (UInt64.max % limit)
        while true {
            let draw = next()
            if draw <= ceiling { return Int(draw % limit) }
        }
    }
}

struct IsolationForest: Sendable {
    indirect enum Node: Sendable {
        case leaf(size: Int)
        case split(feature: Int, threshold: Double, left: Node, right: Node)
    }

    static let minTrainingRows = 16

    private let treeLimit: Int
    private let subsampleLimit: Int
    private let depthCap: Int
    private var rng: SplitMix64
    private var trees: [Node] = []
    private var normalizer = 1.0
    private var featureCount = 0

    init(nTrees: Int = 64, subsample: Int = 256, maxDepth: Int = 8, seed: UInt64 = 0x5EED) {
        treeLimit = max(0, nTrees)
        subsampleLimit = max(2, subsample)
        depthCap = max(1, maxDepth)
        rng = SplitMix64(seed: seed)
    }

    var treeCount: Int { trees.count }
    var isFitted: Bool { !trees.isEmpty }

    @discardableResult
    mutating func fit(_ data: [[Double]]) -> Int {
        trees = []
        let finite = data.filter { row in row.allSatisfy(\.isFinite) }
        guard finite.count >= Self.minTrainingRows, let width = finite.first?.count, width > 0 else { return 0 }
        let rows = finite.filter { $0.count == width }.sorted { (lhs: [Double], rhs: [Double]) -> Bool in
            for (left, right) in zip(lhs, rhs) where left.bitPattern != right.bitPattern {
                return left.isTotallyOrdered(belowOrEqualTo: right)
            }
            return false
        }
        guard rows.count >= Self.minTrainingRows else { return 0 }

        featureCount = width
        normalizer = Self.expectedPathLength(min(subsampleLimit, rows.count))

        for _ in 0 ..< treeLimit {
            let sample = rows.count <= subsampleLimit ? rows : subsample(rows, count: subsampleLimit)
            trees.append(build(sample, depth: 0))
        }
        return trees.count
    }

    func score(_ x: [Double]) -> Double {
        guard !trees.isEmpty, x.count >= featureCount, x.allSatisfy(\.isFinite) else { return 0 }
        let meanPath = trees.reduce(0.0) { $0 + Self.pathLength(of: x, in: $1) } / Double(trees.count)
        return pow(2.0, -meanPath / normalizer)
    }

    static func expectedPathLength(_ n: Int) -> Double {
        guard n > 1 else { return 1 }
        let harmonic = log(Double(n - 1)) + 0.577_215_664_9
        return 2 * harmonic - 2 * Double(n - 1) / Double(n)
    }


    private mutating func subsample(_ rows: [[Double]], count: Int) -> [[Double]] {
        var pool = rows
        for index in 0 ..< count {
            let pick = index + rng.nextInt(below: pool.count - index)
            pool.swapAt(index, pick)
        }
        return Array(pool.prefix(count))
    }

    private mutating func build(_ points: [[Double]], depth: Int) -> Node {
        if points.count <= 1 || depth >= depthCap { return .leaf(size: points.count) }

        let width = points[0].count
        var lows = [Double](repeating: 0, count: width)
        var highs = [Double](repeating: 0, count: width)
        var candidates: [Int] = []
        for feature in 0 ..< width {
            var lo = points[0][feature], hi = points[0][feature]
            for point in points {
                if point[feature] < lo { lo = point[feature] }
                if point[feature] > hi { hi = point[feature] }
            }
            lows[feature] = lo; highs[feature] = hi
            if lo != hi { candidates.append(feature) }
        }
        guard !candidates.isEmpty else { return .leaf(size: points.count) }

        let feature = candidates[rng.nextInt(below: candidates.count)]
        let threshold = lows[feature] + (highs[feature] - lows[feature]) * rng.nextUnitDouble()
        var left: [[Double]] = []
        var right: [[Double]] = []
        left.reserveCapacity(points.count)
        right.reserveCapacity(points.count)
        for point in points {
            if point[feature] < threshold { left.append(point) } else { right.append(point) }
        }
        if left.isEmpty || right.isEmpty { return .leaf(size: points.count) }
        return .split(feature: feature, threshold: threshold,
                      left: build(left, depth: depth + 1),
                      right: build(right, depth: depth + 1))
    }


    static func pathLength(of x: [Double], in tree: Node) -> Double {
        var node = tree
        var depth = 0.0
        while true {
            switch node {
            case .leaf(let size):
                return depth + expectedPathLength(size)
            case .split(let feature, let threshold, let left, let right):
                node = x[feature] < threshold ? left : right
                depth += 1
            }
        }
    }
}

struct AnomalyPopulation: Sendable {
    static let zThreshold = 3.5

    private let medians: [Double]
    private let scales: [Double]

    init(vectors: [[Double]]) {
        let width = vectors.first?.count ?? 0
        medians = (0..<width).map { f in Self.median(vectors.map { $0[f] }) }
        scales = (0..<width).map { f in
            let col = vectors.map { $0[f] }
            let med = Self.median(col)
            let mad = Self.median(col.map { abs($0 - med) })
            return mad > 0 ? mad : Self.mean(col.map { abs($0 - med) })
        }
    }

    func worstDeviation(of v: [Double], threshold: Double = AnomalyPopulation.zThreshold,
                               among: Set<Int>? = nil) -> (feature: Int, score: Double)? {
        guard medians.count == v.count, !v.isEmpty else { return nil }
        var best: (Int, Double)?
        for f in v.indices {
            guard scales[f] > 1e-9, among?.contains(f) ?? true else { continue }
            let z = 0.6745 * (v[f] - medians[f]) / scales[f]
            if abs(z) >= threshold, best == nil || abs(z) > abs(best!.1) { best = (f, z) }
        }
        return best
    }

    static func median(_ xs: [Double]) -> Double {
        guard !xs.isEmpty else { return 0 }
        let s = xs.sorted()
        let m = s.count / 2
        return s.count % 2 == 1 ? s[m] : (s[m - 1] + s[m]) / 2
    }

    static func mean(_ xs: [Double]) -> Double {
        xs.isEmpty ? 0 : xs.reduce(0, +) / Double(xs.count)
    }
}

enum ReferenceOutlierDetector {
    static func detect(vectors: [[Double]], watchlistGeo: [Bool] = []) -> [FlowOutlierDetector.Outlier] {
        typealias D = FlowOutlierDetector
        guard vectors.count >= SecurityAlertEngine.mlMinFlows else { return [] }
        var forest = IsolationForest(nTrees: 100, subsample: 256, seed: 0x5EED)
        guard forest.fit(vectors) > 0 else { return [] }
        let population = AnomalyPopulation(vectors: vectors)
        var found: [D.Outlier] = []
        for (i, v) in vectors.enumerated() {
            let score = forest.score(v)
            guard score >= D.extremeScoreFloor else { continue }
            let geo = watchlistGeo.indices.contains(i) && watchlistGeo[i]
            if let x = population.worstDeviation(of: v, threshold: D.extremeDeviation, among: D.volumeFeatures) {
                found.append(D.Outlier(index: i, score: score, feature: x.feature, deviation: abs(x.score)))
            } else if score >= (geo ? D.geoScoreFloor : D.scoreFloor), let z = population.worstDeviation(of: v) {
                found.append(D.Outlier(index: i, score: score, feature: z.feature, deviation: abs(z.score)))
            }
        }
        found.sort { ($0.score, $1.index) > ($1.score, $0.index) }
        return Array(found.prefix(D.budget(count: vectors.count)))
    }
}
