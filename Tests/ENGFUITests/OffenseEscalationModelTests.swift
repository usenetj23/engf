import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Offense escalation in the model") struct OffenseEscalationModelTests {
    @Test func relaunchDoesNotCountTheSameIncidentAgain() {
        let m = AppModel.preview
        let scanner = "198.51.100.7"
        for port in UInt16(1)...UInt16(14) {
            m.handle(.opened(T.flow(T.browser, host: "scanner.example", ip: scanner, port: port)))
        }
        m.refreshConnections()
        let now = Date()
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        #expect(m.offenseLedger.tier(kind: ThreatPatternKind.portScan.rawValue, entity: scanner, at: now) == 1)
        m.patternEngine = PatternEngine(policy: m.patternEngine.policy)
        m.patternCursors = [:]
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        #expect(m.offenseLedger.tier(kind: ThreatPatternKind.portScan.rawValue, entity: scanner, at: now) == 1)
    }
}
