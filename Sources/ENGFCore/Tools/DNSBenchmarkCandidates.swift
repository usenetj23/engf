import Foundation

public struct DNSBenchmarkCandidate: Sendable, Hashable, Identifiable {
    public enum Source: Sendable, Hashable {
        case system, preset, custom
    }

    public let name: String
    public let upstream: DNSUpstream
    public let source: Source

    public init(name: String, upstream: DNSUpstream, source: Source) {
        self.name = name
        self.upstream = upstream
        self.source = source
    }

    public var address: String { Self.address(of: upstream) }
    public var id: String { address }

    public var transport: String {
        switch upstream.kind {
        case .plain: tr("Plain")
        case .dot: "DoT"
        case .doh: "DoH"
        case .doq: "DoQ"
        }
    }

    static func address(of upstream: DNSUpstream) -> String {
        switch upstream.kind {
        case .plain(let host, let port): port == 53 ? host : "\(host):\(port)"
        case .dot(let host, let port): "\(host):\(port)"
        case .doq(let host, let port): "quic://\(host):\(port)"
        case .doh(let url): url
        }
    }

    public static func build(systemResolvers: [String],
                             presets: [DNSResolverPreset] = DNSResolverPreset.all,
                             publicResolvers: [DNSBenchmarkResolvers.Entry] = DNSBenchmarkResolvers.all,
                             custom: [String]) -> (candidates: [DNSBenchmarkCandidate], rejected: [String]) {
        var seen = Set<String>()
        var result: [DNSBenchmarkCandidate] = []
        var rejected: [String] = []
        func add(_ candidate: DNSBenchmarkCandidate) {
            if seen.insert(candidate.id.lowercased()).inserted { result.append(candidate) }
        }
        for address in systemResolvers where !address.contains("%") {
            guard let upstream = DNSUpstream(.plain(host: address, port: 53)) else { continue }
            add(DNSBenchmarkCandidate(name: tr("System resolver \(address)"), upstream: upstream, source: .system))
        }
        for preset in presets {
            guard let upstream = DNSUpstream.parse(preset.address) else { continue }
            add(DNSBenchmarkCandidate(name: preset.name, upstream: upstream, source: .preset))
        }
        for entry in publicResolvers {
            guard let upstream = DNSUpstream.parse(entry.address) else { continue }
            add(DNSBenchmarkCandidate(name: entry.name, upstream: upstream, source: .preset))
        }
        for text in custom {
            let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            guard let upstream = DNSUpstream.parse(trimmed) else { rejected.append(trimmed); continue }
            add(DNSBenchmarkCandidate(name: trimmed, upstream: upstream, source: .custom))
        }
        return (result, rejected)
    }
}

public enum DNSBenchmarkPlan {
    public enum Kind: Sendable, Equatable {
        case warmUp
        case cached
        case uncached
    }

    public struct Step: Sendable, Equatable {
        public let name: String
        public let kind: Kind
    }

    public static let cachedNames = ["www.wikipedia.org", "www.apple.com", "www.example.com"]
    public static let uncachedDomains = ["wikipedia.org", "apple.com", "example.com"]
    public static let cachedRounds = 2
    public static let uncachedRounds = 3
    public static let giveUpAfter = 3
    public static let connectPort: UInt16 = 443

    public static func steps(label: () -> String) -> [Step] {
        var steps = cachedNames.map { Step(name: $0, kind: .warmUp) }
        for _ in 0..<cachedRounds { steps += cachedNames.map { Step(name: $0, kind: .cached) } }
        for _ in 0..<uncachedRounds { steps += uncachedDomains.map { Step(name: "\(label()).\($0)", kind: .uncached) } }
        return steps
    }

    public static func randomLabel() -> String {
        String(format: "%016llx", UInt64.random(in: .min ... .max))
    }
}
