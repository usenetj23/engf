import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Late reports of the filter") struct LateReportTests {
    private let hour: TimeInterval = 3_600
    private let program = AppIdentity(name: "Uploader", bundleID: "com.example.uploader", path: "/Applications/Uploader.app/Contents/MacOS/Uploader",
                                      signing: .developer("Example", team: "ABCDE12345"))

    private func connection(at date: Date, port: UInt16 = 443) -> Connection {
        Connection(app: program, endpoint: Endpoint(host: nil, ip: "198.51.100.7", port: port, transport: .tcp), firstSeen: date,
                   verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test", wouldHave: .ask))
    }

    @Test(arguments: [12.0, 72.0]) func anOldCommandInADNSAnswerDoesNotRunAPassInThePast(hours: Double) {
        let m = AppModel.preview
        m.updateSettings { $0.autoLockdownOnCritical = true }
        m.handle(.dnsCommand(DNSCommandAnswer(name: "x.example", application: nil, server: "198.51.100.53", excerpt: "curl",
                                              at: Date().addingTimeInterval(-hours * hour))))
        #expect(!m.lockdown && m.handledCriticals.isEmpty)
        m.refreshSecurityIntelligence(now: Date())
        #expect(m.lockdown == m.securityAlerts.contains { $0.kind == .dnsCommand })
        #expect(m.lockdown == (hours < 24))
    }

    @Test func anOldInspectionFindingWaitsForTheNextPass() {
        let m = AppModel.preview
        let old = connection(at: Date().addingTimeInterval(-12 * hour))
        m.handle(.opened(old))
        m.handle(.inspected(InspectionReport(connectionID: old.id, host: "old.example", port: 443, at: old.lastSeen, weakTls: "TLS 1.0")))
        #expect(!m.securityAlerts.contains { $0.kind == .weakTls })
        m.refreshSecurityIntelligence(now: Date())
        #expect(m.securityAlerts.contains { $0.kind == .weakTls })
    }

    @Test func aNewCommandInADNSAnswerStillActsAtOnce() {
        let m = AppModel.preview
        m.updateSettings { $0.autoLockdownOnCritical = true }
        m.handle(.dnsCommand(DNSCommandAnswer(name: "x.example", application: nil, server: "198.51.100.53", excerpt: "curl", at: Date())))
        #expect(m.lockdown)
    }

    @Test func connectionsSpreadOverHoursAreNotOneBurst() {
        let m = AppModel.preview
        m.updateSettings(by: .user) {
            $0.attackPatternAutoBlockEnabled = true
            $0.connectionRates = ConnectionRatePolicy(mode: .block, maxConnections: 10)
        }
        let now = Date()
        m.handle(.opened(connection(at: now.addingTimeInterval(-9 * hour), port: 3306)))
        m.refreshConnections()
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        let rules = m.rules.count
        for i in 0 ..< 48 { m.handle(.opened(connection(at: now.addingTimeInterval(-8 * hour + Double(i) * 590), port: 3306))) }
        m.refreshConnections()
        #expect(m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: []).isEmpty)
        #expect(m.rules.count == rules && m.stickyAlerts.isEmpty)

        for _ in 0 ..< 48 { m.handle(.opened(connection(at: now, port: 3306))) }
        m.refreshConnections()
        #expect(!m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: []).isEmpty, "a burst of now still counts")
    }

    @Test(arguments: [600.0, 8.0]) func aPassBetweenListRefreshesMakesNoBurstEither(apart: Double) {
        let m = AppModel.preview
        m.updateSettings(by: .user) { $0.attackPatternAutoBlockEnabled = true }
        let now = Date(), first = now.addingTimeInterval(-47 * apart - 5)
        m.handle(.opened(connection(at: first.addingTimeInterval(-9 * hour), port: 3306)))
        m.refreshConnections()
        m.refreshSecurityIntelligence(now: now)
        let rules = m.rules.count
        for i in 0 ..< 47 { m.handle(.opened(connection(at: first.addingTimeInterval(Double(i) * apart), port: 3306))) }
        m.refreshSecurityIntelligence(now: now)
        m.refreshConnections()
        m.refreshSecurityIntelligence(now: now)
        #expect(!m.securityAlerts.contains { $0.kind == .bruteForce })
        #expect(m.rules.count == rules)
    }

    @Test func aConnectionCountsInTheTimeItWasMade() {
        let m = AppModel.preview
        let now = Date(), old = now.addingTimeInterval(-10 * hour)
        m.handle(.opened(connection(at: old)))
        #expect(m.accumulatedOpenings.isEmpty)
        let minutes = m.flowTraffic.takeDirty().filter { $0.resolution == .minute && $0.opened > 0 }
        #expect(minutes.map(\.opened) == [1])
        #expect(minutes.allSatisfy { abs(Double($0.start) - old.timeIntervalSince1970) <= 60 })
        m.handle(.opened(connection(at: now)))
        #expect(m.accumulatedOpenings.values.reduce(0, +) == 1)
    }

    @Test func monitoringOffersNoRuleForAnOldConnection() {
        let m = AppModel(store: try! Store(location: .memory), evaluator: RuleEngineEvaluator(), alertQueue: AlertQueue())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.setMonitorOnly(true)
        var old = connection(at: Date().addingTimeInterval(-8 * hour))
        old.endpoint.host = "a.example.com"
        m.suggestRule(for: old)
        #expect(m.pendingAlerts.isEmpty)
        old.lastSeen = Date()
        m.suggestRule(for: old)
        #expect(m.pendingAlerts.count == 1)
    }
}
