import Foundation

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

public struct IsolationForest: Sendable {
    indirect enum Node: Sendable {
        case leaf(size: Int)
        case split(feature: Int, threshold: Double, left: Node, right: Node)
    }

    public static let minTrainingRows = 16

    private let treeLimit: Int
    private let subsampleLimit: Int
    private let depthCap: Int
    private var rng: SplitMix64
    private var trees: [Node] = []
    private var normalizer = 1.0
    private var featureCount = 0

    public init(nTrees: Int = 64, subsample: Int = 256, maxDepth: Int = 8, seed: UInt64 = 0x5EED) {
        treeLimit = max(0, nTrees)
        subsampleLimit = max(2, subsample)
        depthCap = max(1, maxDepth)
        rng = SplitMix64(seed: seed)
    }

    public var treeCount: Int { trees.count }
    public var isFitted: Bool { !trees.isEmpty }

    @discardableResult
    public mutating func fit(_ data: [[Double]]) -> Int {
        trees = []
        let finite = data.filter { row in row.allSatisfy(\.isFinite) }
        guard finite.count >= Self.minTrainingRows, let width = finite.first?.count, width > 0 else { return 0 }
        let rows = finite.filter { $0.count == width }
        guard rows.count >= Self.minTrainingRows else { return 0 }

        featureCount = width
        normalizer = Self.expectedPathLength(min(subsampleLimit, rows.count))

        for _ in 0 ..< treeLimit {
            let sample = rows.count <= subsampleLimit ? rows : subsample(rows, count: subsampleLimit)
            trees.append(build(sample, depth: 0))
        }
        return trees.count
    }

    public func score(_ x: [Double]) -> Double {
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
