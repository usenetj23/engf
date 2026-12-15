import Foundation

public struct DNSLookupWatch: Sendable {
    public static let window: TimeInterval = 600
    public static let txtFloor = 40
    public static let nameFloor = 25
    public static let factor = 4.0
    static let smoothing = 0.2
    static let dataTypes: Set<String> = ["TXT", "NULL"]
    static let maxTracked = 256

    public struct Finding: Sendable, Hashable {
        public var application: String
        public var txtCount: Int
        public var usualTXT: Double
        public var domain: String?
        public var names: Int
        public var usualNames: Double
        public var occurredAt: Date
    }

    private var txtAverage: [String: Double] = [:]
    private var nameAverage: [String: Double] = [:]
    private var firstSeen: [String: Date] = [:]
    static let learningTime: TimeInterval = 2 * window

    public init() {}

    public mutating func observe(_ records: [DNSQueryRecord], now: Date) -> [Finding] {
        let since = now.addingTimeInterval(-Self.window)
        var txt: [String: Int] = [:]
        var names: [String: [String: Set<String>]] = [:]
        var last: [String: Date] = [:]
        var asked = Set<String>()
        for r in records where r.time >= since {
            guard let app = r.application, !app.isEmpty, !r.name.isEmpty else { continue }
            asked.insert(app)
            if Self.dataTypes.contains(r.type) { txt[app, default: 0] += 1 }
            if !SharedInfrastructure.isCloudEdgeHost(r.name) {
                names[app, default: [:]][DomainName.baseDomain(of: r.name), default: []].insert(r.name.lowercased())
            }
            last[app] = max(last[app] ?? .distantPast, r.time)
        }
        var findings: [Finding] = []
        for app in asked.sorted() {
            let count = txt[app] ?? 0
            let (domain, distinct) = (names[app] ?? [:]).map { ($0.key, $0.value.count) }.max { a, b in (a.1, b.0) < (b.1, a.0) } ?? (nil, 0)
            let usualTXT = txtAverage[app] ?? 0, usualNames = nameAverage[app] ?? 0
            let manyTXT = count >= Self.txtFloor && Double(count) >= Self.factor * usualTXT
            let manyNames = distinct >= Self.nameFloor && Double(distinct) >= Self.factor * usualNames
            let first = firstSeen[app] ?? now
            if firstSeen[app] == nil { firstSeen[app] = now }
            let learning = now.timeIntervalSince(first) < Self.learningTime
            if !learning, manyTXT || manyNames {
                findings.append(Finding(application: app, txtCount: count, usualTXT: usualTXT, domain: manyNames ? domain : nil,
                                        names: distinct, usualNames: usualNames, occurredAt: last[app] ?? now))
            } else {
                txtAverage[app] = learn(usualTXT, Double(count), known: txtAverage[app] != nil)
                nameAverage[app] = learn(usualNames, Double(distinct), known: nameAverage[app] != nil)
            }
        }
        for app in txtAverage.keys where !asked.contains(app) {
            txtAverage[app] = learn(txtAverage[app] ?? 0, 0, known: true)
            nameAverage[app] = learn(nameAverage[app] ?? 0, 0, known: true)
        }
        if txtAverage.count > Self.maxTracked {
            for app in txtAverage.filter({ $0.value < 0.5 }).keys { txtAverage[app] = nil; nameAverage[app] = nil; firstSeen[app] = nil }
        }
        return findings
    }

    private func learn(_ average: Double, _ sample: Double, known: Bool) -> Double {
        known ? average + Self.smoothing * (sample - average) : sample
    }
}

extension DNSLookupWatch.Finding {
    public func alert(applicationName: String) -> SecurityAlert {
        var parts: [String] = []
        if let domain {
            parts.append("\(names) different names under \(domain)")
        }
        if txtCount >= DNSLookupWatch.txtFloor, Double(txtCount) >= DNSLookupWatch.factor * usualTXT {
            parts.append("\(txtCount) TXT lookups")
        }
        let usual = usualTXT < 1 ? "it normally makes almost none" : "it normally makes about \(Int(usualTXT.rounded()))"
        return SecurityAlert(kind: .dnsLookupVolume, severity: .warning,
                             message: "\(applicationName) made \(parts.joined(separator: " and ")) in 10 minutes through the DNS proxy; \(usual)",
                             entity: "app:\(applicationName)", appNames: [applicationName], occurredAt: occurredAt)
    }
}
