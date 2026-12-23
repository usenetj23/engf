import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Secrets and process tree in the model") struct SecretAccessModelTests {
    private let reader = CaptureProcess(path: "/opt/tool", signingID: "tool", pid: 7)

    private func model() -> AppModel {
        let model = AppModel(store: try! Store(location: .memory))
        model.updateSettings(by: .user) { $0.secretAccessMode = .monitor }
        return model
    }

    private func read(denied: Bool = false) -> EndpointReports {
        EndpointReports(secretReads: [SecretReadEvent(process: reader, subject: "SSH keys", path: "/Users/ann/.ssh/id", denied: denied, at: Date())])
    }

    @Test func aReadIsAFindingAndTheProgramCanBeAllowed() {
        let model = model()
        model.receiveEndpointReports(read())
        model.receiveEndpointReports(read())
        #expect(model.securityAlerts.map(\.kind) == [.secretRead] && model.secretReaders.count == 1)
        #expect(model.setCaptureAccessRule(for: model.secretReaders[0], allow: true, in: .secrets) == nil)
        #expect(model.settings.secretAccessRules.map(\.path) == ["/opt/tool"] && model.settings.captureAccessRules.isEmpty)
        #expect(model.captureAccessConfig(ownTeamID: nil).secretRules == model.settings.secretAccessRules)
        model.removeCaptureAccessRule(model.settings.secretAccessRules[0].id, in: .secrets)
        #expect(model.settings.secretAccessRules.isEmpty)
        model.updateSettings(by: .user) { $0.secretAccessMode = .off }
        #expect(model.secretReaders.isEmpty && !model.usesEndpointExtension)
    }

    @Test func connectingToANewServerAfterwardsIsCriticalAndToAKnownOneIsNot() {
        let model = model(), now = Date()
        func connection(_ host: String, at date: Date) -> Connection {
            Connection(app: AppIdentity(name: "tool", tileHex: "#000000", path: "/opt/tool", signing: .adHoc, id: "/opt/tool"),
                       endpoint: Endpoint(host: host, ip: "93.184.216.34", port: 443, transport: .tcp), direction: .outgoing,
                       interface: .wifi, state: .established, firstSeen: date, isLive: true, pid: 7, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: ""))
        }
        let suspect = SuspectProcess(process: ProcessKey(pid: 7, seconds: 1, microseconds: 0), reason: .readSecret, at: now, program: "/bin/cat", subject: "SSH keys")
        model.handle(.opened(connection("known.example", at: now.addingTimeInterval(-60))))
        model.handle(.suspect(SuspectConnection(suspect: suspect, connection: connection("known.example", at: now))))
        #expect(model.securityAlerts.allSatisfy { $0.kind != .secretReadThenConnected })
        model.handle(.suspect(SuspectConnection(suspect: suspect, connection: connection("new.example", at: now))))
        let found = model.securityAlerts.first { $0.kind == .secretReadThenConnected }
        #expect(found?.severity == .critical && found?.entity == "new.example" && found?.message.hasPrefix("cat read SSH keys, then tool connected") == true)
    }

    @Test func theAlertSaysWhyItAsks() {
        let model = model()
        var alert = PendingAlert(app: AppIdentity(name: "tool", tileHex: "#000000", path: "/opt/tool", signing: .adHoc, id: "/opt/tool"),
                                 endpoint: Endpoint(host: "a.com", ip: "1.2.3.4", port: 443, transport: .tcp))
        let plain = alert.dedupeKey
        #expect(model.systemWarnings(for: alert).isEmpty)
        alert.suspicion = .readSecret
        #expect(model.systemWarnings(for: alert) == [.secretRead] && alert.dedupeKey != plain)
        alert.suspicion = .signatureInvalid
        #expect(model.systemWarnings(for: alert) == [.signatureInvalidated])
    }

    @Test func theNewestProfileIsKnownToTheDNSSettings() {
        let model = model(), now = Date()
        model.updateSettings(by: .user) { $0.systemNoticesEnabled = true; $0.processTreeEnabled = true }
        #expect(model.newestProfile == nil && model.captureAccessConfig(ownTeamID: nil).followsProcesses)
        model.receiveEndpointReports(EndpointReports(notices: [SystemNotice(kind: .profile, at: now.addingTimeInterval(-9), name: "Old"),
                                                               SystemNotice(kind: .profile, at: now, name: "Encrypted DNS")]))
        #expect(model.newestProfile?.message.contains("Encrypted DNS") == true)
    }
}
