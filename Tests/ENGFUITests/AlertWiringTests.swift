import Foundation
import Testing
import ENGFCore
@testable import ENGFUI


@MainActor
@Suite("Alert wiring") struct AlertWiringTests {
    private let mib: UInt64 = 1_024 * 1_024

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private func conn(_ app: String, host: String? = nil, ip: String, port: UInt16, sent: UInt64 = 0,
                      received: UInt64 = 0, count: Int = 1, first: Date, last: Date) -> Connection {
        Connection(app: AppIdentity(name: app, path: "/usr/local/bin/\(app)", signing: CodeSigning(kind: .adHoc)),
                   endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp), direction: .outgoing,
                   bytesSent: sent, bytesReceived: received, connectionCount: count,
                   firstSeen: first, lastSeen: last,
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    private func load(_ m: AppModel, _ list: [Connection]) {
        for c in list { m.flows[c.id] = c }
        m.rebuildConnections()
    }

    private func curlRule(_ title: String = "curl out") -> CustomAlertRule {
        CustomAlertRule(title: title, clauses: [CustomRuleClause(field: .processName, op: .equals, values: ["curl"])])
    }


    @Test("An auto-block rule denies the scanning address in both directions")
    func autoBlockRuleMatchesTheOffendingIP() throws {
        let m = try model()
        m.setMode(.silentAllow)
        m.updateSettings { $0.attackPatternAutoBlockEnabled = true }
        let now = Date()
        load(m, (0 ..< 12).map { conn("nmap", ip: "203.0.113.66", port: UInt16(20 + $0), first: now, last: now) })
        m.refreshSecurityIntelligence(now: now)
        #expect(m.rules.contains { $0.name.hasPrefix("Auto-block 203.0.113.66") })
        let inbound = ConnectionRequest(app: T.browser, host: nil, ip: "203.0.113.66", port: 22, direction: .incoming)
        let outbound = ConnectionRequest(app: T.browser, host: "scan.example", ip: "203.0.113.66", port: 443)
        #expect(m.evaluate(inbound, now: now)?.action == .deny)
        #expect(m.evaluate(outbound, now: now)?.action == .deny)
    }

    @Test("Auto-block never targets the local network")
    func autoBlockNeverTargetsLocalNetwork() throws {
        let m = try model()
        m.updateSettings { $0.attackPatternAutoBlockEnabled = true }
        let now = Date()
        load(m, (0 ..< 12).map { conn("Finder", ip: "192.168.1.1", port: UInt16(20 + $0), first: now, last: now) })
        m.refreshSecurityIntelligence(now: now)
        #expect(!m.rules.contains { $0.name.contains("192.168.1.1") })
    }

    @Test("An expired auto-block is not installed again without new evidence")
    func expiredAutoBlockIsNotReinstalledWithoutNewEvidence() throws {
        let m = try model()
        m.updateSettings { $0.attackPatternAutoBlockEnabled = true; $0.attackPatternAutoBlockTTLMinutes = 15 }
        let now = Date()
        load(m, (0 ..< 12).map { conn("nmap", ip: "203.0.113.67", port: UInt16(20 + $0), first: now, last: now) })
        m.refreshSecurityIntelligence(now: now)
        let ids = m.rules.filter { $0.name.hasPrefix("Auto-block 203.0.113.67") }.map(\.id)
        #expect(!ids.isEmpty)
        m.removeRules(ids)
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(16 * 60))
        #expect(!m.rules.contains { $0.name.hasPrefix("Auto-block 203.0.113.67") })
    }

    @Test("A history fed newest first does not confirm patterns spread over hours")
    func historySpreadOverHoursIsNotAScan() throws {
        let m = try model()
        let now = Date()
        load(m, (0 ..< 12).map { i in
            let at = now.addingTimeInterval(-Double(i) * 3_600)
            return conn("Mail", ip: "203.0.113.68", port: UInt16(900 + i), first: at, last: at)
        })
        m.refreshSecurityIntelligence(now: now)
        #expect(!m.securityAlerts.contains { $0.kind == .portScan && $0.entity == "203.0.113.68" })
    }


    @Test("Lifting lockdown by hand sticks for a finding that already acted")
    func autoLockdownDoesNotReengageForTheSameFinding() throws {
        let m = try model()
        m.updateSettings { $0.autoLockdownOnCritical = true }
        let now = Date()
        load(m, (0 ..< 3).map { conn("curl", ip: "203.0.113.70", port: UInt16(8000 + $0), sent: 100 * mib, first: now, last: now) })
        m.refreshSecurityIntelligence(now: now)
        #expect(m.lockdown)
        m.setLockdown(false)
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(60))
        #expect(!m.lockdown)
    }

    @Test("A malicious threat-intel verdict engages auto-lockdown once")
    func threatIntelVerdictEngagesLockdownOnce() throws {
        let m = try model()
        m.updateSettings { $0.autoLockdownOnCritical = true }
        let now = Date()
        load(m, [conn("Safari", host: "bad.example", ip: "203.0.113.72", port: 443, sent: 10, first: now, last: now)])
        m.threatVerdicts = ["203.0.113.72": ThreatIntelVerdict(ip: "203.0.113.72", provider: .abuseipdb, status: .malicious,
                                                               score: 100, detail: "reported", checkedAt: now)]
        m.refreshSecurityIntelligence(now: now)
        #expect(m.securityAlerts.contains { $0.kind == .threatHit && $0.severity == .critical })
        #expect(m.lockdown)
        m.setLockdown(false)
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(60))
        #expect(!m.lockdown)
    }

    @Test("Handled critical findings survive a restart of the model")
    func handledCriticalsArePersisted() async throws {
        let store = try Store(location: .memory)
        let m = AppModel(store: store, evaluator: RuleEngineEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        let now = Date()
        load(m, (0 ..< 3).map { conn("curl", ip: "203.0.113.73", port: UInt16(8000 + $0), sent: 100 * mib, first: now, last: now) })
        m.refreshSecurityIntelligence(now: now)
        #expect(!m.handledCriticals.isEmpty)
        await m.flushPersistence()
        let again = AppModel(store: store)
        await again.load()
        #expect(Set(again.handledCriticals.keys) == Set(m.handledCriticals.keys))
    }

    @Test("Cleared findings are not sent to the webhook")
    func clearedFindingsAreNotSentToWebhook() throws {
        let m = try model()
        m.updateSettings { $0.webhookURL = "http://127.0.0.1:9/hook" }
        let now = Date()
        load(m, (0 ..< 3).map { conn("curl", ip: "203.0.113.71", port: UInt16(8000 + $0), sent: 100 * mib, first: now, last: now) })
        m.clearAlerts(now: now.addingTimeInterval(1))
        m.webhookLastDispatch = [:]
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(11 * 60))
        #expect(m.webhookLastDispatch.isEmpty)
    }


    @Test("A custom-rule finding stays in the feed on the next pass")
    func customRuleAlertSurvivesNextPass() throws {
        let m = try model()
        try m.addCustomRule(curlRule())
        let now = Date()
        load(m, [conn("curl", host: "x.example", ip: "203.0.113.80", port: 443, first: now, last: now)])
        m.refreshSecurityIntelligence(now: now)
        #expect(m.securityAlerts.contains { $0.kind == .custom })
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(60))
        #expect(m.securityAlerts.contains { $0.kind == .custom })
        #expect(m.customRules.rules[0].hitCount == 1)
    }

    @Test("A kill chain stays in the feed on the next pass and can be ignored")
    func killChainAlertSurvivesNextPass() throws {
        let m = try model()
        let now = Date()
        load(m, [
            conn("implant", host: "c2.example", ip: "203.0.113.90", port: 4444, sent: 10, first: now, last: now),
            conn("implant", host: "c2.example", ip: "203.0.113.90", port: 80, sent: 200 * mib, first: now, last: now),
            conn("implant", host: "c2.example", ip: "203.0.113.90", port: 8443, sent: 10, count: 20,
                 first: now.addingTimeInterval(-600), last: now),
        ])
        m.threatVerdicts = ["203.0.113.90": ThreatIntelVerdict(ip: "203.0.113.90", provider: .abuseipdb, status: .malicious,
                                                               score: 100, detail: "reported", checkedAt: now)]
        m.refreshSecurityIntelligence(now: now)
        #expect(m.securityAlerts.contains { $0.kind == .killchain })
        m.refreshSecurityIntelligence(now: now.addingTimeInterval(60))
        let chain = try #require(m.securityAlerts.first { $0.kind == .killchain })
        m.ignoreSecurityAlert(chain)
        #expect(!m.securityAlerts.contains { $0.kind == .killchain })
    }


    @Test("Re-importing an export does not duplicate rules")
    func reimportingExportDoesNotDuplicateIDs() throws {
        let m = try model()
        try m.addCustomRule(curlRule())
        let result = m.importCustomRulesJSON(try m.exportCustomRulesJSON())
        #expect(result.added == 0)
        let ids = m.customRules.rules.map(\.id)
        #expect(ids.count == 1 && Set(ids).count == ids.count)
    }

    @Test("A rules file made to keep the app busy is refused")
    func hugeOrDeepRulesFile() throws {
        let m = try model()
        try m.addCustomRule(curlRule())
        let huge = m.importCustomRulesJSON("[" + String(repeating: " ", count: CustomAlertRuleJSON.maxBytes) + "]")
        #expect(huge.added == 0 && huge.dropped == ["The file is larger than 32 MB."])
        let depth = CustomAlertRuleJSON.maxBytes / 2
        let deep = m.importCustomRulesJSON(String(repeating: "[", count: depth) + String(repeating: "]", count: depth))
        #expect(deep.added == 0 && deep.dropped.count == 1)
        #expect(m.customRules.rules.count == 1)
    }

    @Test("What an import leaves out is named")
    func importsNameWhatTheyLeaveOut() throws {
        let m = try model()
        try m.addCustomRule(curlRule("First"))
        let again = m.importCustomRulesJSON(try m.exportCustomRulesJSON())
        #expect(again.added == 0 && again.dropped == ["First: already present"])
        let sigma = (0..<300).map { "title: R\($0)\ndetection:\n  s:\n    DestinationPort: \($0 + 1)\n  condition: s" }.joined(separator: "\n---\n")
        let many = m.importCustomRules(file: Data(sigma.utf8), isSigma: true)
        #expect(many.added == 255 && many.dropped == ["R255: rule limit (256) reached", "and 44 more"])
        for isSigma in [true, false] {
            #expect(m.importCustomRules(file: Data(), isSigma: isSigma).dropped == ["empty file"])
            #expect(m.importCustomRules(file: Data([0x5B, 0xFF, 0x5D]), isSigma: isSigma).dropped == ["The file is not UTF-8 text."])
        }
    }

    @Test("What eNGF exports it reads back, however large the rules, and none a person has is cut")
    func exportsAreReadBack() throws {
        func rule(_ title: String, _ count: Int) -> CustomAlertRule {
            CustomAlertRule(title: title, clauses: [CustomRuleClause(field: .processName, op: .contains, values: (0..<count).map { "\($0) " + String(repeating: "\"", count: 190) })])
        }
        let m = try model()
        let first = m.importCustomRulesJSON(try CustomAlertRuleJSON.exportRules((0..<6).map { rule("R\($0)", 5_000) }))
        #expect(first.added == 4 && first.dropped == ["R4", "R5"].map { "\($0): the custom rules together are larger than 8 MB" })
        let text = try m.exportCustomRulesJSON()
        let other = try model()
        #expect(other.importCustomRules(file: Data(text.utf8), isSigma: false).added == 4)
        #expect(other.customRules.rules.map(\.clauses) == m.customRules.rules.map(\.clauses))

        let old = (0..<6).map { rule("Old \($0)", 6_000) }
        other.customRules = CustomAlertRuleSet(old)
        let large = try other.exportCustomRulesJSON()
        #expect(large.utf8.count > CustomAlertRuleJSON.maxTotal && other.customRules.rules.count == 6)
        #expect(CustomAlertRuleJSON.importRules(large, upTo: CustomAlertRuleJSON.maxBytes).rules.map(\.clauses) == old.map(\.clauses))
        var edited = old[0]
        edited.clauses[0].values.append("one more")
        #expect(throws: CustomRuleProblem.self) { try other.updateCustomRule(edited) }
        edited.clauses[0].values.removeLast(2)
        try other.updateCustomRule(edited)
        #expect(throws: CustomRuleProblem.self) { try other.addCustomRule(rule("New", 1)) }
        other.customRules = CustomAlertRuleSet((0..<6).map { rule("Huge \($0)", 15_000) })
        #expect(throws: CustomRuleProblem.self) { try other.exportCustomRulesJSON() }
    }

    @Test("Editing a rule keeps its place, enabled state and counters")
    func editingKeepsPlaceAndState() throws {
        let m = try model()
        let first = curlRule("First")
        try m.addCustomRule(first)
        try m.addCustomRule(curlRule("Second"))
        m.setCustomRuleEnabled(id: first.id, false)
        try m.updateCustomRule(CustomAlertRule(id: first.id, title: "First edited",
                                               clauses: [CustomRuleClause(field: .remotePort, op: .equals, values: ["22"])]))
        #expect(m.customRules.rules.map(\.title) == ["First edited", "Second"])
        #expect(m.customRules.rules[0].isEnabled == false)
    }
}
