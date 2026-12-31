import Foundation
import Testing
@testable import ENGFCore


private let mib: UInt64 = 1_024 * 1_024
private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

private func conn(_ app: String = "Chrome", host: String? = nil, ip: String, port: UInt16 = 443,
                  sent: UInt64 = 0, received: UInt64 = 0, direction: TrafficDirection = .outgoing,
                  first: Date, last: Date, count: Int = 1) -> Connection {
    Connection(app: AppIdentity(name: app, path: "/Applications/\(app).app", signing: CodeSigning(kind: .unsigned)),
               endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp), direction: direction,
               bytesSent: sent, bytesReceived: received, connectionCount: count,
               firstSeen: first, lastSeen: last,
               verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
}

@Suite("Alert detector hardening")
struct AlertDetectorHardeningTests {


    @Test("Bursts confirmed while the network settles are forgotten, other patterns stay")
    func forgettingBurstsKeepsOtherPatterns() {
        let engine = PatternEngine()
        let uploads = ([443, 8443, 4443] as [UInt16]).map { conn(ip: "198.51.100.9", port: $0, sent: 100 * mib, first: t0, last: t0) }
        let window = ConnectionMoves(ConnectionList(uploads + [conn(ip: "198.51.100.20", first: t0, last: t0, count: 150)]))
        let (new, dropped) = engine.pass(window, now: t0, isSettling: true)
        #expect(new.map(\.pattern.kind) == [.exfiltrationBurst] && dropped == 1)
        #expect(engine.confirmedPatterns.map(\.kind) == [.exfiltrationBurst])
    }

    @Test("Downloaded bytes never count as exfiltration, sent ones do")
    func downloadIsNotExfiltration() {
        for (sent, received, kinds) in [(1_000, 300 * mib, []), (100 * mib, 0, [ThreatPatternKind.exfiltrationBurst])] {
            let engine = PatternEngine()
            for port in [443, 8443, 4443] as [UInt16] { _ = engine.take(conn(ip: "17.253.1.1", port: port, sent: sent, received: received, first: t0, last: t0)) }
            #expect(engine.confirmedPatterns.map(\.kind) == kinds)
        }
    }

    @Test("Events newer than the observation time do not join its window")
    func newestFirstFeedDoesNotCollapseHoursIntoOneWindow() {
        let engine = PatternEngine()
        for i in (0 ..< 12).reversed() {
            let at = t0.addingTimeInterval(Double(i) * 3_600)
            _ = engine.take(conn(ip: "198.51.100.7", port: UInt16(1_000 + i), first: at, last: at))
        }
        #expect(engine.confirmedPatterns.isEmpty)
    }

    @Test("A record counts what it gained; one older than the window counts as one connection without bytes")
    func recordsCountWhatTheyGained() {
        let engine = PatternEngine()
        let young = conn("ssh", ip: "198.51.100.22", port: 22, first: t0, last: t0.addingTimeInterval(50), count: 500)
        #expect(engine.take(young).contains { $0.kind == .bruteForce && $0.occurrences == 500 })
        #expect(engine.take(conn(ip: "198.51.100.31", port: 22, sent: 900 * mib, first: t0.addingTimeInterval(-86_400), last: t0, count: 800)).isEmpty)
    }

    @Test("Local network, resolvers and resolver ports are never fed or blocked")
    func protectedTargets() {
        #expect(AttackPatternGuard.isProtected(entity: "192.168.1.1"))
        #expect(AttackPatternGuard.isProtected(entity: "127.0.0.1"))
        #expect(AttackPatternGuard.isProtected(entity: "fe80::1"))
        #expect(AttackPatternGuard.isProtected(entity: "1.1.1.1"))
        #expect(AttackPatternGuard.isProtected(entity: ""))
        #expect(!AttackPatternGuard.isProtected(entity: "203.0.113.66"))
        for (ip, port, isCounted) in [("203.0.113.5", 53, false), ("10.0.0.2", 445, false), ("203.0.113.5", 443, true)] as [(String, UInt16, Bool)] {
            #expect(PatternEngine().take(conn(ip: ip, port: port, first: t0, last: t0, count: 200)).isEmpty != isCounted)
        }
        var blocked = conn(ip: "142.251.98.113", port: 443, first: t0, last: t0, count: 200)
        blocked.verdict = Verdict(action: .deny, source: .modeDefault(.silentAllow), reason: "test")
        #expect(PatternEngine().take(blocked).isEmpty)
    }


    @Test("“≠” with several values means none of them")
    func notEqualsWithListMeansNoneOf() {
        let clause = CustomRuleClause(field: .processName, op: .notEquals, values: ["Safari", "Chrome"])
        #expect(clause.matches(conn("Safari", ip: "203.0.113.5", first: t0, last: t0)) == false)
        #expect(clause.matches(conn("Chrome", ip: "203.0.113.5", first: t0, last: t0)) == false)
        #expect(clause.matches(conn("curl", ip: "203.0.113.5", first: t0, last: t0)))
    }

    @Test("Replacing a rule keeps its position, enabled state and counters")
    func replaceKeepsPositionAndCounters() throws {
        let first = CustomAlertRule(title: "First", isEnabled: false,
                                    clauses: [CustomRuleClause(field: .processName, op: .equals, values: ["curl"])],
                                    hitCount: 7, lastHitAt: t0)
        let second = CustomAlertRule(title: "Second", clauses: [CustomRuleClause(field: .remotePort, op: .equals, values: ["22"])])
        var set = CustomAlertRuleSet([first, second])
        let edited = CustomAlertRule(id: first.id, title: "First edited",
                                     clauses: [CustomRuleClause(field: .processName, op: .equals, values: ["wget"])])
        try set.replace(edited)
        #expect(set.rules.map(\.id) == [first.id, second.id])
        let stored = set.rules[0]
        #expect(stored.title == "First edited" && stored.clauses == edited.clauses)
        #expect(stored.isEnabled == false && stored.hitCount == 7 && stored.lastHitAt == t0)
        #expect(throws: CustomRuleProblem.self) {
            try set.replace(CustomAlertRule(title: "Missing", clauses: edited.clauses))
        }
    }


    @Test("`selection and not filter` is left out: the selection alone would match more")
    func sigmaSelectionAndNotFilterIsRefused() throws {
        let yaml = """
        title: Curl to evil
        detection:
          selection:
            Image|endswith: curl
            DestinationHostname: evil.example
          filter:
            DestinationHostname: good.example
          condition: selection and not filter
        """
        let result = try SigmaImport.convert(yaml)
        #expect(result.rules.isEmpty && result.warnings.contains { $0.contains("“not”") })
    }

    @Test("`a and b` becomes one rule with both conditions")
    func sigmaAndOfSelectionsIsOneRule() throws {
        let yaml = """
        title: Both
        detection:
          sel_a:
            Image|endswith: curl
          sel_b:
            DestinationPort: 4444
          condition: sel_a and sel_b
        """
        let result = try SigmaImport.convert(yaml)
        #expect(result.rules.count == 1)
        #expect(result.rules.allSatisfy { $0.clauses.count == 2 })
    }

    @Test("`and` binds before `or`: one rule for each way")
    func sigmaMixedCondition() throws {
        let yaml = """
        title: Mixed
        detection:
          sel_a:
            Image|endswith: curl
          sel_b:
            DestinationPort: 4444
          sel_c:
            DestinationPort: 31337
          condition: sel_a and sel_b or sel_c
        """
        let result = try SigmaImport.convert(yaml)
        #expect(result.warnings.isEmpty && result.rules.map { $0.clauses.flatMap(\.values) } == [["curl", "4444"], ["31337"]])
    }

    @Test("`1 of sel*` picks every selection with that prefix")
    func sigmaPrefixPattern() throws {
        let yaml = """
        title: Ports
        detection:
          sel_a:
            DestinationPort: 4444
          sel_b:
            DestinationPort: 31337
          other:
            DestinationPort: 80
          condition: 1 of sel*
        """
        let result = try SigmaImport.convert(yaml)
        #expect(result.rules.compactMap { $0.clauses.first?.values.first }.sorted() == ["31337", "4444"])
    }


    @Test("The feed holds one alert per id, with every application kept")
    func engineDoesNotEmitDuplicateAlertIDs() {
        let a = conn("Safari", host: "plain.example", ip: "203.0.113.9", port: 80, sent: 10, first: t0, last: t0)
        let b = conn("curl", host: "plain.example", ip: "203.0.113.9", port: 80, sent: 10, first: t0, last: t0)
        let alerts = SecurityAlertEngine.evaluate(connections: [a, b], now: t0)
        let ids = alerts.map(\.id)
        #expect(Set(ids).count == ids.count)
        #expect(alerts.first { $0.kind == .cleartext }?.appNames == ["Safari", "curl"])
    }
}
