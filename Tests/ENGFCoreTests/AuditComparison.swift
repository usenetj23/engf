import Foundation
import Testing
@testable import ENGFCore

private struct DayMaker {
    var random: SeededGenerator
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    static let hosts = ["www.google.com", "ads.criteo.com", "hotjar.com", "META.example", "github.com", "a.example", "b.example", "rr1.googlevideo.com", "analytics.a.example", "zażółć.example"]
    static let programs = ["Safari", "curl", "Zen", "a.example"]
    static let bundles = ["com.apple.WebKit.Networking", "app.zen-browser.zen", "com.apple.nsurlsessiond", nil]
    static let paths = ["/usr/bin/curl", "/usr/libexec/nsurlsessiond", "/Applications/Zen.app", "/opt/x", "/usr/libexec/trustd", nil]
    static let syslogs = ["203.0.113.5", "10.0.0.1", "logs.example.com", "nas", "x.LOCAL", "[::ffff:192.168.1.5]", "100.64.0.9", "::ffff:203.0.113.5", "a.corp.", "", "2001:db8::1"]

    mutating func chance(_ percent: Int) -> Bool { Int.random(in: 0..<100, using: &random) < percent }
    mutating func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }
    mutating func number(_ range: ClosedRange<Int>) -> Int { Int.random(in: range, using: &random) }

    mutating func connection() -> Connection {
        let host = chance(75) ? pick(Self.hosts) : nil
        var endpoint = Endpoint(host: host, ip: "203.0.113.\(number(1...80))", port: pick([443, 80, 8443, 22]), transport: .tcp)
        if chance(60) {
            endpoint.geo = chance(10) ? .local : GeoLocation(country: "x", countryCode: pick(["RU", "PL", "KP", "US"]), latitude: 1, longitude: 1)
        }
        if chance(20) { endpoint.onLocalSubnet = chance(50) }
        let isDenied = chance(40)
        let verdict = Verdict(action: isDenied ? .deny : .allow, source: .modeDefault(isDenied ? .silentDeny : .silentAllow), reason: "t")
        let made = Connection(app: AppIdentity(name: pick(Self.programs), path: "/x", signing: CodeSigning(kind: .unsigned)), endpoint: endpoint,
                              direction: chance(85) ? .outgoing : .incoming, bytesSent: UInt64(number(0...9_000)), bytesReceived: UInt64(number(0...9_000)),
                              connectionCount: number(0...9), firstSeen: now.addingTimeInterval(-600), lastSeen: now, verdict: verdict)
        return chance(70) ? made.reported() : made
    }

    mutating func alert() -> SecurityAlert {
        let entity = chance(20) ? "app:" + pick(Self.programs) : pick(Self.hosts + Self.programs + ["elsewhere.example"])
        return SecurityAlert(kind: pick(SecurityAlertKind.allCases), severity: pick([.info, .warning, .warning, .critical]), message: "m\(number(0...99))", entity: entity,
                             appNames: [pick(Self.programs)], occurredAt: now)
    }

    mutating func rule() -> Rule {
        let ref = AppRef(name: "p", bundleID: pick(Self.bundles), path: pick(Self.paths))
        let app: AppMatcher = pick([.any, .appleServices, .app(ref), .app(ref), .app(ref), .tag("t"), .developer(DeveloperRef(teamID: "T", name: "D"))])
        var rule = Rule(action: chance(85) ? .allow : .deny,
                        condition: RuleCondition(app: app, server: chance(85) ? .any : .domain("example.com"), port: pick([.any, .single(443), .single(80), .single(8080), .range(80, 443)])),
                        isEnabled: chance(85), groupID: UUID())
        if chance(5) { rule.exceptionForBlocklistID = UUID() }
        return rule
    }

    mutating func posture() -> AuditPosture {
        AuditPosture(status: pick([.active, .active, .active, .off]), monitorOnly: chance(10), paused: chance(10), lockdown: chance(15), mode: pick(OperatingMode.allCases),
                     incomingDefault: pick(IncomingDefault.allCases), enabledBlocklists: number(0...6), staleBlocklistNames: (0..<number(0...3)).map { "l\($0)" },
                     settingsLocked: chance(50), rules: (0..<number(0...6)).map { _ in rule() }, unansweredAlerts: number(0...12),
                     ruleReview: RuleReview(rules: number(0...2), findings: ["Unused 1"]), syslogHost: chance(80) ? pick(Self.syslogs) : nil,
                     syslogTransport: pick(SyslogTransport.allCases), dnsProtection: chance(50) ? .on : nil)
    }
}

@Suite("Audit comparison") struct AuditComparison {
    private static func told(_ audit: SecurityAudit) -> [String] {
        var audit = audit
        let lines = (audit.posture + audit.findings).map { "\($0)" } + audit.anyServerRules.map { "\($0)" } + audit.recommendations.map { "\($0)" }
        let counts = audit.alertCounts.map { "\($0.key.rawValue) \($0.value)" }.sorted()
        (audit.posture, audit.findings, audit.anyServerRules, audit.recommendations, audit.alertCounts) = ([], [], [], [], [:])
        return lines + counts + ["\(audit)"]
    }

    @Test func theLibraryScoresAsSwiftDid() {
        var maker = DayMaker(random: SeededGenerator(11))
        var advice: Set<String> = [], factors: Set<String> = [], scores: Set<Int> = []
        for round in 0..<1_500 {
            let connections = (0..<maker.pick([0, 3, 30, 120])).map { _ in maker.connection() }, alerts = (0..<maker.pick([0, 2, 12, 60])).map { _ in maker.alert() }
            let posture = maker.posture()
            let new = AuditEngine.evaluate(alerts: alerts, connections: connections, posture: posture, now: maker.now)
            let old = ReferenceAudit.evaluate(alerts: alerts, connections: connections, posture: posture, now: maker.now)
            let (made, wanted) = (Self.told(new), Self.told(old))
            #expect(made == wanted, "round \(round): \(zip(made, wanted).filter { $0 != $1 })")
            let resolved = ["203.0.113.7": "x.doubleclick.net", "203.0.113.8": "", "203.0.113.9": "snap.example"]
            let newScore = PrivacyScoreEngine.evaluate(connections: connections, alerts: alerts, resolvedHosts: resolved)
            #expect(newScore == ReferencePrivacyScore.evaluate(connections: connections, alerts: alerts, resolvedHosts: resolved), "round \(round)")
            advice.formUnion(new.recommendations.map { String($0.text.drop { $0.isNumber }) })
            factors.formUnion(newScore.factors.map(\.rule))
            scores.insert(new.score)
        }
        #expect(advice.count == 17 && factors.count == 9 && scores.count > 60, "\(advice.sorted()) \(factors.count) \(scores.count)")
    }
}
