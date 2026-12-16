import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Weak negotiated TLS in the app")
struct WeakTlsModelTests {
    private func model() throws -> AppModel { AppModel(store: try Store(location: .memory)) }

    @Test("Weak TLS is a warning naming the program, the server and what was weak; the connection stays allowed")
    func findingOnly() throws {
        let m = try model()
        let flow = T.flow(T.slack, host: "old.example", ip: "203.0.113.9")
        m.handle(.opened(flow))
        m.handle(.inspected(InspectionReport(connectionID: flow.id, host: "old.example", port: 443,
                                             identified: IdentifiedProtocol(kind: .tls, detail: "1.0"), weakTls: "TLS 1.0")))
        m.refreshConnections()
        #expect(m.connection(id: flow.id)?.verdict.action == .allow)
        let found = m.securityAlerts.filter { $0.kind == .weakTls }
        #expect(found.count == 1 && found.first?.severity == .warning && found.first?.entity == "old.example")
        let message = try #require(found.first?.message)
        #expect(message.contains(T.slack.name) && message.contains("old.example") && message.contains("TLS 1.0"))
        #expect(!message.contains("ended"))
    }

    @Test("A flow ended for weak TLS shows as blocked with its own source and reason")
    func droppedShowsBlocked() throws {
        let m = try model()
        let flow = T.flow(T.slack, host: "old.example", ip: "203.0.113.9")
        m.handle(.opened(flow))
        m.handle(.inspected(InspectionReport(connectionID: flow.id, host: "old.example", port: 443,
                                             weakTls: "RC4 cipher suite 0x0005", droppedForWeakTls: true)))
        m.refreshConnections()
        let c = try #require(m.connection(id: flow.id))
        #expect(c.state == .blocked && c.verdict.action == .deny && !c.isLive)
        #expect(c.verdict.source == .weakTls && c.verdict.reason == "Weak TLS negotiated: RC4 cipher suite 0x0005")
        #expect(m.securityAlerts.first { $0.kind == .weakTls }?.message.contains("ended") == true)
    }

    @Test("An ignored host or an ignored kind raises nothing")
    func ignored() throws {
        let report = InspectionReport(connectionID: "none", host: "printer.local", port: 443, weakTls: "SSL 3.0")
        let byHost = try model()
        byHost.updateSettings(by: .user) { $0.alertsIgnoredHosts = ["printer.local"] }
        byHost.handle(.inspected(report))
        #expect(byHost.securityAlerts.filter { $0.kind == .weakTls }.isEmpty)
        let byKind = try model()
        byKind.updateSettings(by: .user) { $0.alertsIgnoredKinds = [SecurityAlertKind.weakTls.rawValue] }
        byKind.handle(.inspected(report))
        #expect(byKind.securityAlerts.filter { $0.kind == .weakTls }.isEmpty)
    }

    @Test("The filter is told to block weak TLS only with inspection on and the option chosen")
    func settingsForTheFilter() throws {
        let m = try model()
        #expect(!m.settings.inspectionBlocksWeakTls)
        m.updateSettings(by: .user) { $0.inspectionBlocksWeakTls = true }
        #expect(!m.engineConfiguration.inspection.blocksWeakTlsInForce)
        m.updateSettings(by: .user) { $0.inspectionEnabled = true }
        #expect(m.engineConfiguration.inspection.blocksWeakTlsInForce)
        m.updateSettings(by: .user) { $0.inspectionBlocksWeakTls = false }
        #expect(!m.engineConfiguration.inspection.blocksWeakTls)
    }
}
