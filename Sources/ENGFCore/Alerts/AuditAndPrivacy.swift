import Foundation


public struct PrivacyScore: Sendable, Codable, Hashable {
    public enum Source: String, Sendable, Codable, Hashable {
        case trackers, beaconing, suspiciousPorts, criticalAlerts, warnings, encryptedTraffic
    }

    public struct Factor: Sendable, Codable, Hashable {
        public var text: String
        public var penalty: Int
        public var bad: Bool
        public var source: Source?
        public var rule: String
        public var examples: [String]

        public init(text: String, penalty: Int, bad: Bool, source: Source? = nil, rule: String = "", examples: [String] = []) {
            self.text = text; self.penalty = penalty; self.bad = bad; self.source = source; self.rule = rule; self.examples = examples
        }
    }
    public var score: Int
    public var grade: String
    public var label: String
    public var factors: [Factor]
}

public enum PrivacyScoreEngine {
    private enum Factor: UInt8 { case trackers, trackerShare, advertisers, beacons, ports, critical, warnings, encrypted, clean }

    public static func evaluate(connections: [Connection], alerts: [SecurityAlert],
                                resolvedHosts: [String: String] = [:]) -> PrivacyScore {
        let outside = connections.filter { $0.direction == .outgoing && !$0.endpoint.isLocalForScores }
        var block = FindingCore.ask(.privacy) {
            $0.list(outside) { wire, c in
                let endpoint = c.endpoint
                wire.text(endpoint.displayHost)
                wire.optionalText(endpoint.host ?? resolvedHosts[endpoint.ip].flatMap { $0.isEmpty ? nil : $0 })
                wire.number(endpoint.port)
                wire.number(c.bytesSent &+ c.bytesReceived)
            }
            $0.list(alerts) { $0.byte($1.kind.wireCode); $0.byte($1.severity.wireCode) }
        }
        let score = block?.count() ?? 0, grade = Int(block?.number(UInt8.self) ?? 4), label = Int(block?.number(UInt8.self) ?? 4)
        let factors = block?.list { block -> PrivacyScore.Factor? in
            let factor = Factor(rawValue: block.number()), number = block.count(), penalty = block.count(), places = block.list { $0.count() }
            return factor.map { factor in
                let (text, source, rule) = words(factor, number)
                let examples = places.map { place in
                    switch factor {
                    case .trackers, .trackerShare, .advertisers, .encrypted, .clean: outside[place].endpoint.displayHost
                    case .beacons, .ports: alerts[place].entity
                    case .critical, .warnings: alerts[place].message
                    }
                }
                return .init(text: text, penalty: penalty, bad: factor != .encrypted && factor != .clean, source: source, rule: rule, examples: examples)
            }
        } ?? []
        return PrivacyScore(score: score, grade: ["A", "B", "C", "D", "F"][grade],
                            label: [tr("Excellent"), tr("Good"), tr("Average##score"), tr("Weak"), tr("Critical##score")][label], factors: factors.compactMap { $0 })
    }

    private static func words(_ factor: Factor, _ number: Int) -> (text: String, source: PrivacyScore.Source, rule: String) {
        switch factor {
        case .trackers: (tr("\(number) ad/tracking networks contacted"), .trackers,
            tr("4 points per tracking host, at most 28."))
        case .trackerShare: (tr("\(number)% of traffic went to ad/tracking hosts"), .trackers,
            tr("1 point per 3% of outgoing traffic to tracking hosts above 3%, at most 15."))
        case .advertisers: (tr("\(number) ad-network hosts"), .trackers,
            tr("3 points per ad-network host beyond the tracking hosts, at most 12."))
        case .beacons: (tr("\(number) beaconing destinations"), .beaconing,
            tr("12 points per beaconing destination, at most 24."))
        case .ports: (tr("\(number) suspicious-port contacts"), .suspiciousPorts,
            tr("7 points per suspicious-port contact, at most 18."))
        case .critical: (tr("\(number) critical alerts"), .criticalAlerts,
            tr("10 points per critical alert, at most 20."))
        case .warnings: (tr("\(number) warnings"), .warnings,
            tr("2 points per warning beyond the first 5, at most 10."))
        case .encrypted: (tr("\(number)% of traffic on HTTPS ports"), .encryptedTraffic,
            tr("Shown when more than 70% of outgoing traffic uses ports 443 or 8443. It does not add points."))
        case .clean: (tr("No ad or tracking networks contacted"), .trackers,
            tr("No outgoing connection went to a known ad or tracking host."))
        }
    }
}
