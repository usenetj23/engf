import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Audit posture from the model") struct AuditPostureModelTests {
    @Test func theSyslogServerReachesTheAuditOnlyWhileForwardingIsSetUp() throws {
        let m = AppModel(store: try Store(location: .memory))
        #expect(m.auditPosture(now: Date()).syslogHost == nil)
        m.settings.syslogTarget = "203.0.113.5:514"
        m.settings.syslogTransport = .tcp
        let posture = m.auditPosture(now: Date())
        #expect(posture.syslogHost == "203.0.113.5")
        #expect(posture.syslogTransport == .tcp)
    }

    @Test func anIgnoredBrowserStillBypassesDNSProtection() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.settings.dnsProtectionEnabled = true
        m.dnsProxyState = .active
        let chrome = SecurityAlert(kind: .appDoH, severity: .info, message: "", entity: "browser:dns.google",
                                   appNames: ["Google Chrome"], occurredAt: Date())
        m.lastDoHFindings = [chrome]
        m.settings.alertsIgnoredHosts = [chrome.entity]
        #expect(m.auditPosture(now: Date()).dnsProtection == .bypassed(systemLookups: false, programs: [], browsers: ["Google Chrome"]))
        m.lastDoHFindings = []
        #expect(m.auditPosture(now: Date()).dnsProtection == .on)
    }
}
