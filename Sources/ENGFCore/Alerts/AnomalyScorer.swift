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

    public static let names = [stored("upload bytes"), stored("download bytes"), stored("connection count"),
                               stored("mean interval"), stored("active span"), stored("port"),
                               stored("bytes per connection"), stored("upload share")]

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

public struct TrafficBaseline: Sendable {
    public var mean: Double = 0
    public var spread: Double = 0
    public var samples: Int = 0
    public var peak: Double = 0

    public init(mean: Double = 0, spread: Double = 0, samples: Int = 0, peak: Double = 0) {
        self.mean = mean; self.spread = spread; self.samples = samples; self.peak = peak
    }
}

public struct VolumeBaselineState: Sendable {
    public var baselines: [String: TrafficBaseline]
    public var lastBucket: Int

    public init(baselines: [String: TrafficBaseline] = [:], lastBucket: Int = 0) {
        self.baselines = baselines; self.lastBucket = lastBucket
    }
}

public struct VolumePass {
    public struct Raised { public let appID: String, minute: Int, bytes: Double, deviation: Double, usual: Double }

    public let raised: [Raised]
    public let baselines: [String: TrafficBaseline]
    public let told: Set<String>

    public init(minutes: [[String: Double]], baselines: [String: TrafficBaseline], told: Set<String>) {
        let ids = minutes.reduce(into: Set(baselines.keys)) { $0.formUnion($1.keys) }.sorted()
        var block = FindingCore.ask(.volume) {
            $0.list(ids) { wire, id in
                wire.optional(baselines[id]) { $0.number($1.mean.bitPattern); $0.number($1.spread.bitPattern); $0.number(Int64($1.samples)); $0.number($1.peak.bitPattern) }
                wire.flag(told.contains(id))
                wire.list(minutes) { $0.optional($1[id]) { $0.number($1.bitPattern) } }
            }
        }
        let after = block?.list { block in
            (block.optional { TrafficBaseline(mean: $0.double(), spread: $0.double(), samples: Int($0.number(Int64.self)), peak: $0.double()) }, block.flag())
        } ?? []
        var kept: [String: TrafficBaseline] = [:], known = told
        for (id, (baseline, isTold)) in zip(ids, after) {
            kept[id] = baseline
            if isTold { known.insert(id) } else { known.remove(id) }
        }
        self.baselines = kept
        self.told = known
        raised = block?.list { Raised(appID: ids[$0.count()], minute: $0.count(), bytes: $0.double(), deviation: $0.double(), usual: $0.double()) } ?? []
    }
}
