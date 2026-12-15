import Foundation

public struct FlowFeatures: Sendable, Hashable {
    public var uploadBytes: Double
    public var downloadBytes: Double
    public var connections: Double
    public var meanInterval: Double
    public var span: Double
    public var port: Double
    public var bytesPerConnection: Double
    public var uploadShare: Double

    public static let names = ["upload bytes", "download bytes", "connection count",
                               "mean interval", "active span", "port",
                               "bytes per connection", "upload share"]

    public var vector: [Double] {
        [uploadBytes, downloadBytes, connections, meanInterval, span, port, bytesPerConnection, uploadShare]
    }

    public init(uploadBytes: Double, downloadBytes: Double, connections: Double, meanInterval: Double,
                span: Double, port: Double, bytesPerConnection: Double, uploadShare: Double) {
        self.uploadBytes = uploadBytes; self.downloadBytes = downloadBytes; self.connections = connections
        self.meanInterval = meanInterval; self.span = span; self.port = port
        self.bytesPerConnection = bytesPerConnection; self.uploadShare = uploadShare
    }

    public static func extract(from c: Connection) -> FlowFeatures {
        let span = max(0, c.lastSeen.timeIntervalSince(c.firstSeen))
        let meanInterval = span / Double(max(1, c.connectionCount - 1))
        let total = Double(c.bytesSent &+ c.bytesReceived)
        let perConnection = total / Double(max(1, c.connectionCount))
        let share = total > 0 ? Double(c.bytesSent) / total : 0
        return FlowFeatures(uploadBytes: log1p(Double(c.bytesSent)),
                            downloadBytes: log1p(Double(c.bytesReceived)),
                            connections: log1p(Double(c.connectionCount)),
                            meanInterval: log1p(meanInterval),
                            span: log1p(span),
                            port: Double(c.endpoint.port) / 65_535,
                            bytesPerConnection: log1p(perConnection),
                            uploadShare: share)
    }
}

public struct AnomalyPopulation: Sendable {
    public static let zThreshold = 3.5

    private let medians: [Double]
    private let scales: [Double]

    public init(vectors: [[Double]]) {
        let width = vectors.first?.count ?? 0
        medians = (0..<width).map { f in Self.median(vectors.map { $0[f] }) }
        scales = (0..<width).map { f in
            let col = vectors.map { $0[f] }
            let med = Self.median(col)
            let mad = Self.median(col.map { abs($0 - med) })
            return mad > 0 ? mad : Self.mean(col.map { abs($0 - med) })
        }
    }

    public func worstDeviation(of v: [Double], threshold: Double = AnomalyPopulation.zThreshold,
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

public struct TrafficBaseline: Sendable, Codable {
    public static let alpha = 0.15
    public static let minSamples = 12
    public static let zLimit = 4.0
    public static let peakDecay = 0.999
    public static let peakMargin = 1.5

    public var mean: Double = 0
    public var spread: Double = 0
    public var samples: Int = 0
    public var peak: Double = 0

    public init(mean: Double = 0, spread: Double = 0, samples: Int = 0, peak: Double = 0) {
        self.mean = mean; self.spread = spread; self.samples = samples; self.peak = peak
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mean = try c.decodeIfPresent(Double.self, forKey: .mean) ?? 0
        spread = try c.decodeIfPresent(Double.self, forKey: .spread) ?? 0
        samples = try c.decodeIfPresent(Int.self, forKey: .samples) ?? 0
        peak = try c.decodeIfPresent(Double.self, forKey: .peak) ?? 0
    }

    private enum CodingKeys: String, CodingKey { case mean, spread, samples, peak }

    public mutating func observe(bytes: Double) {
        let d = bytes - mean
        mean += Self.alpha * d
        spread = (1 - Self.alpha) * (spread + Self.alpha * d * d)
        peak = max(peak * Self.peakDecay, bytes)
        samples += 1
    }

    public func zScore(bytes: Double) -> Double? {
        guard samples >= Self.minSamples, mean > 0, bytes >= mean else { return nil }
        let sigma = max(sqrt(spread), mean * 0.1)
        return (bytes - mean) / sigma
    }

    public func deviation(bytes: Double) -> Double? {
        guard let z = zScore(bytes: bytes), z >= Self.zLimit, bytes > peak * Self.peakMargin else { return nil }
        return z
    }
}

public struct VolumeBaselineState: Sendable, Codable {
    public var baselines: [String: TrafficBaseline]
    public var lastBucket: Int

    public init(baselines: [String: TrafficBaseline] = [:], lastBucket: Int = 0) {
        self.baselines = baselines; self.lastBucket = lastBucket
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        baselines = try c.decodeIfPresent([String: TrafficBaseline].self, forKey: .baselines) ?? [:]
        lastBucket = try c.decodeIfPresent(Int.self, forKey: .lastBucket) ?? 0
    }

    private enum CodingKeys: String, CodingKey { case baselines, lastBucket }
}