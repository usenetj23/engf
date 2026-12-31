import Foundation
import Testing
@testable import ENGFCore

@Suite("Findings together, against the reference") struct FindingCoreTests {
    private static let now = Date(timeIntervalSinceReferenceDate: 800_000_000.3)
    private static let entities = ["evil.example", "Evil.example", "203.0.113.7", "2001:db8::1", " 203.0.113.7 ", "app:Tool", "app: ", "", " \n", "é.example", "e\u{301}.example", "a|b", "\u{200b}", "ΑΣ"]
    private static let programs = ["Tool", "tool", " Tool\n", "", "\u{200b} ", "é", "e\u{301}", "\u{212a}iro", "İ", "ΑΣ", "a:b", "z"]
    private static let kinds = SecurityAlertKind.allCases + SecurityAlertKind.allCases.filter { $0.oldFamily != nil } + SecurityAlertKind.allCases.filter { $0.oldFamily != nil }

    private func pick<T>(_ values: [T], _ random: inout SplitMix64) -> T { values[random.nextInt(below: values.count)] }

    private func finding(_ random: inout SplitMix64, at: Date) -> SecurityAlert {
        let count = pick([0, 0, 1, 1, 2, 4], &random)
        return SecurityAlert(kind: pick(Self.kinds, &random), severity: pick(AlertSeverity.allCases, &random),
                             message: pick(["short", "", String(repeating: "e\u{301}", count: 130), String(repeating: "x", count: 81)], &random),
                             entity: pick(Self.entities, &random), appNames: (0..<count).map { _ in pick(Self.programs, &random) }, occurredAt: at)
    }

    private func findings(_ random: inout SplitMix64, _ most: Int) -> [SecurityAlert] {
        (0..<random.nextInt(below: most)).map { _ in
            finding(&random, at: Self.now.addingTimeInterval(pick([0, 0, -1, -0.5, -3_600, -86_399, -86_400, -86_400.5, -200_000, 5], &random) - Double(random.nextInt(below: 4)) * 86_400))
        }
    }

    @Test func everyKindIsKnownByItsPlace() {
        for (place, kind) in SecurityAlertKind.allCases.enumerated() {
            #expect(SecurityAlertKind.facts[kind] == .init(number: UInt8(place), isAboutHost: kind.oldEntityIsHost, advice: kind.oldSuggestedAction), "\(kind)")
            #expect(SecurityAlertKind(wireCode: UInt8(place)) == kind)
        }
        #expect(SecurityAlertKind.facts.count == SecurityAlertKind.allCases.count)
    }

    @Test func equalFindingsMergeAsBefore() {
        var random = SplitMix64(seed: 1)
        for _ in 0..<3_000 {
            let list = findings(&random, 40)
            #expect(SecurityAlert.uniqued(list) == ReferenceMerge.uniqued(list))
        }
    }

    @Test func incidentsAreAsBefore() {
        var random = SplitMix64(seed: 2)
        var confidences: [IncidentConfidence: Int] = [:]
        for _ in 0..<3_000 {
            let list = findings(&random, 40), window: TimeInterval = pick([86_400, 1, 3_600], &random)
            let found = IncidentBuilder.incidents(from: list, window: window)
            #expect(found == ReferenceIncidents.incidents(from: list, window: window))
            for incident in found { confidences[incident.confidence, default: 0] += 1 }
        }
        #expect(confidences.count == 3)
    }

    @Test func fatigueIsAsBefore() {
        var random = SplitMix64(seed: 3)
        for _ in 0..<3_000 {
            var list = findings(&random, 60)
            if random.nextInt(below: 3) == 0 { list = list.enumerated().map { i, alert in i % 5 < 2 ? SecurityAlert(kind: .portScan, severity: .info, message: "", entity: "", appNames: [], occurredAt: alert.occurredAt) : alert } }
            let window: TimeInterval = pick([86_400, 7_200, 1, 90_000, 400_000], &random)
            #expect(AlertFatigue.analyze(alerts: list, now: Self.now, window: window) == ReferenceFatigue.analyze(alerts: list, now: Self.now, window: window))
        }
    }

    @Test func chainsAreAsBefore() {
        var random = SplitMix64(seed: 4)
        var fired = 0
        for _ in 0..<400 {
            var new = KillChainCorrelator(), old = ReferenceKillChain()
            var now = Self.now
            for step in 0..<150 {
                now += pick([0, 1, 30, 300, 899.5, 900, 3_600], &random) * (random.nextInt(below: 3) == 0 ? 1 : 0)
                var alert = finding(&random, at: now.addingTimeInterval(-pick([0, 0, 0, 10, 899, 900], &random)))
                if random.nextInt(below: 4) > 0 { alert.appNames = ["Tool"] }
                if step == 70 {
                    var copy = new
                    _ = copy.observeChain(alert, now: now)
                }
                let found = new.observeChain(alert, now: now), expected = old.observeChain(alert, now: now)
                #expect(found?.entityKey == expected?.entityKey && found?.entity == expected?.entity)
                #expect(found?.families == expected?.families && found?.message == expected?.message && found?.firedAt == expected?.firedAt)
                #expect(found?.steps.map { [$0.family, $0.kind.rawValue, $0.message, "\($0.at)"] } == expected?.steps.map { [$0.family, $0.kind.rawValue, $0.message, "\($0.at)"] })
                #expect(found?.alert == expected?.alert(kind: .killchain))
                if found != nil { fired += 1 }
            }
            #expect(new.trackedEntities == old.trackedEntities && new.chainsFired == old.chainsFired)
        }
        #expect(fired > 500)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_FINDING_TIMES"] != nil)) func times() {
        var random = SplitMix64(seed: 5)
        let list = (0..<500).map { i in
            var alert = finding(&random, at: Self.now.addingTimeInterval(-Double(i) * 100))
            alert = SecurityAlert(kind: alert.kind, severity: alert.severity, message: "m", entity: "host\(i % 300).example", appNames: ["Program \(i % 40)"], occurredAt: alert.occurredAt)
            return alert
        }
        func time(_ name: String, _ body: () -> Void) {
            let clock = ContinuousClock()
            let best = (0..<30).map { _ in clock.measure(body) }.min()!
            print("TIME \(name): \(best)")
        }
        time("merge new") { _ = SecurityAlert.uniqued(list) }
        time("merge old") { _ = ReferenceMerge.uniqued(list) }
        time("incidents new") { _ = IncidentBuilder.incidents(from: list) }
        time("incidents old") { _ = ReferenceIncidents.incidents(from: list) }
        time("fatigue new") { _ = AlertFatigue.analyze(alerts: list, now: Self.now) }
        time("fatigue old") { _ = ReferenceFatigue.analyze(alerts: list, now: Self.now) }
        time("chain new") { var c = KillChainCorrelator(); for alert in list { _ = c.observe(alert, now: Self.now) } }
        time("chain old") { var c = ReferenceKillChain(); for alert in list { _ = c.observe(alert, now: Self.now) } }
    }
}
