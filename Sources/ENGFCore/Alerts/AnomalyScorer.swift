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
        let n = AlertCore.features(of: c)
        return FlowFeatures(uploadBytes: n[0], downloadBytes: n[1], connections: n[2], meanInterval: n[3],
                            span: n[4], port: n[5], bytesPerConnection: n[6], uploadShare: n[7])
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