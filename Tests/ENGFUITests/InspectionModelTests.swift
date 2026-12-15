import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Inspection in the app")
struct InspectionModelTests {
    private func model() throws -> AppModel { AppModel(store: try Store(location: .memory)) }

    private func hit(_ sid: Int, priority: Int, drops: Bool = false) -> InspectionHit {
        InspectionHit(sid: sid, message: "curl over unencrypted HTTP", priority: priority, outbound: true, drops: drops)
    }

    @Test("The protocol goes on the connection, a rule match becomes one finding with the rule's severity")
    func reportUpdatesConnectionAndRaisesFinding() throws {
        let m = try model()
        let flow = T.flow(T.slack, host: "plain.example", ip: "203.0.113.9")
        m.handle(.opened(flow))
        let report = InspectionReport(connectionID: flow.id, host: "plain.example", port: 80,
                                      identified: IdentifiedProtocol(kind: .http, detail: "GET"), hits: [hit(1_000_020, priority: 2)])
        m.handle(.inspected(report))
        m.handle(.inspected(report))
        m.refreshConnections()
        #expect(m.connection(id: flow.id)?.identifiedProtocol?.title == "HTTP (GET)")
        #expect(m.connection(id: flow.id)?.verdict.action == .allow)
        let found = m.securityAlerts.filter { $0.kind == .idsMatch }
        #expect(found.count == 1)
        #expect(found.first?.severity == .warning && found.first?.entity == "plain.example")
        #expect(found.first?.message.contains("sid 1000020") == true)
    }

    @Test("A dropped flow is shown as blocked by the IPS with the rule in its reason")
    func dropShowsBlocked() throws {
        let m = try model()
        let flow = T.flow(T.slack, host: "plain.example", ip: "203.0.113.9")
        m.handle(.opened(flow))
        let dropped = hit(1_000_020, priority: 3, drops: true)
        m.handle(.inspected(InspectionReport(connectionID: flow.id, host: "plain.example", port: 80, hits: [dropped], dropped: dropped)))
        m.refreshConnections()
        let c = try #require(m.connection(id: flow.id))
        #expect(c.state == .blocked && c.verdict.action == .deny && !c.isLive)
        #expect(c.verdict.source == .intrusionPrevention(sid: 1_000_020))
        #expect(c.verdict.reason == "Dropped by IPS: curl over unencrypted HTTP (sid 1000020)")
    }

    @Test("A protocol that does not fit its port is a warning; an ignored host raises nothing")
    func mismatchFinding() throws {
        let m = try model()
        let report = InspectionReport(connectionID: "none", host: "tunnel.example", port: 443,
                                      identified: IdentifiedProtocol(kind: .ssh), mismatch: "SSH on port 443, which is for TLS")
        m.handle(.inspected(report))
        let found = m.securityAlerts.filter { $0.kind == .protocolMismatch }
        #expect(found.count == 1 && found.first?.severity == .warning)
        let quiet = try model()
        quiet.updateSettings(by: .user) { $0.alertsIgnoredHosts = ["tunnel.example"] }
        quiet.handle(.inspected(report))
        #expect(quiet.securityAlerts.filter { $0.kind == .protocolMismatch }.isEmpty)
    }

    @Test("Unrecognised data on 443 is not a finding for Apple system software, but an identified mismatch still is")
    func appleSystemUnknownOn443() throws {
        let apple = AppIdentity(name: "SafeBrowsing", bundleID: "com.apple.Safari.SafeBrowsing.Service",
                                path: "/System/Library/PrivateFrameworks/SafariSafeBrowsing.framework/SafeBrowsing", signing: .apple)
        let m = try model()
        let flow = T.flow(apple, host: "review.example", ip: "203.0.113.7")
        m.handle(.opened(flow))
        m.handle(.inspected(InspectionReport(connectionID: flow.id, host: "review.example", port: 443,
                                             identified: IdentifiedProtocol(kind: .unknown), mismatch: "Port 443 carries something that is not TLS")))
        #expect(m.securityAlerts.filter { $0.kind == .protocolMismatch }.isEmpty)
        m.handle(.inspected(InspectionReport(connectionID: flow.id, host: "review.example", port: 443,
                                             identified: IdentifiedProtocol(kind: .ssh), mismatch: "SSH on port 443, which is for TLS")))
        #expect(m.securityAlerts.filter { $0.kind == .protocolMismatch }.count == 1)
        let other = try model()
        let third = T.flow(T.slack, host: "review.example", ip: "203.0.113.8")
        other.handle(.opened(third))
        other.handle(.inspected(InspectionReport(connectionID: third.id, host: "review.example", port: 443,
                                                 identified: IdentifiedProtocol(kind: .unknown), mismatch: "Port 443 carries something that is not TLS")))
        #expect(other.securityAlerts.filter { $0.kind == .protocolMismatch }.count == 1)
    }

    @Test("The filter is told nothing until inspection is switched on, then the chosen rules and drops")
    func settingsForTheFilter() throws {
        let m = try model()
        #expect(m.engineConfiguration.inspection == InspectionSettings())
        m.updateSettings(by: .user) {
            $0.inspectionEnabled = true
            $0.intrusionDetection = true
            $0.inspectionUsesImportedRules = false
            $0.inspectionDropRules = [1_000_020]
        }
        let sent = m.engineConfiguration.inspection
        #expect(sent.identifies && sent.detects && !sent.prevents && sent.dropSIDs == [1_000_020])
        #expect(sent.rules.count == PacketRuleCatalog.liveDefaults.count)
        m.updateSettings(by: .user) { $0.intrusionPrevention = true }
        #expect(m.engineConfiguration.inspection.preventsInForce)
    }

    @Test("An imported rule numbered like a ready rule is not sent to the filter")
    func importedRuleInReservedRange() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let center = CaptureCenter(directory: dir)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let file = dir.appendingPathComponent("local.rules")
        try Data("""
        alert tcp any any -> any 80 (msg:"collides"; content:"a"; sid:1000005;)
        alert tcp any any -> any 80 (msg:"fine"; content:"b"; sid:3000001;)
        """.utf8).write(to: file)
        try center.importRules([file])
        #expect(center.liveRules.map(\.sid) == [3_000_001])
    }
}
