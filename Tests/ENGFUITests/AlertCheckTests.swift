import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Service checks on an alert") struct AlertCheckTests {
    private func alert(host: String?, ip: String) -> PendingAlert {
        PendingAlert(app: T.browser, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp))
    }

    private func model() throws -> AppModel { AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator()) }

    @Test func offersOnlyWhatMayLeaveTheMac() throws {
        let m = try model()
        #expect(m.checkTargets(for: alert(host: "www.example.com", ip: "93.184.216.34")) == ("93.184.216.34", "www.example.com"))
        #expect(m.checkTargets(for: alert(host: "nas.local", ip: "192.168.1.10")) == (nil, nil))
    }

    @Test func showsAndHandsToTheModelWhatTheServicesSaid() throws {
        let m = try model()
        var report = ShodanReport(ip: "93.184.216.34", found: true)
        report.ports = [80, 443]
        report.vulnerabilities = ["CVE-2017-15906"]
        m.shodanReports["93.184.216.34"] = report
        let a = alert(host: "www.example.com", ip: "93.184.216.34")

        #expect(m.checkResults(for: a).map(\.text) == ["Shodan: ports 80, 443, 1 known flaw"])
        #expect(m.checkResults(for: a).map(\.isWarning) == [true])
        #expect(m.alertFacts(a).contains("CVE-2017-15906"))
    }

    @Test func saysWhenTheProvidersDisagreeAndWhenTheModelHasNotHeardAll() throws {
        let m = try model()
        let a = alert(host: "www.example.com", ip: "93.184.216.34")
        let ip = a.endpoint.ip
        #expect(!m.hasLookedUp(a) && m.reputationDisagreement(for: a) == nil)
        m.aiExplanations[a.id.uuidString] = "Looks fine."
        m.aiHeardChecks[a.id.uuidString] = m.checkFacts(for: a)
        #expect(!m.isAIAnswerOutdated(for: a))

        m.reputationAnswers[ip] = [
            .abuseipdb: ThreatIntelVerdict(ip: ip, provider: .abuseipdb, status: .clean, score: 0, detail: "0 reports"),
            .virustotal: ThreatIntelVerdict(ip: ip, provider: .virustotal, status: .malicious, score: 90, detail: "3 engines"),
        ]

        #expect(m.hasLookedUp(a))
        #expect(m.reputationDisagreement(for: a) == "Services disagree: 1 clean, 1 malicious")
        #expect(m.isAIAnswerOutdated(for: a))
    }
}
