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

    @Test func aToolThatReadsAnEnvFileIsAllowedInThatProjectOnly() {
        let model = model(), node = CaptureProcess(path: "/opt/node", signingID: "node", teamID: "NODE", pid: 7, isHardenedRuntime: true, isNameProven: true)
        let editor = CaptureProcess(path: "/Applications/E.app/Contents/MacOS/E", signingID: "org.e", teamID: "E", isHardenedRuntime: true, isNameProven: true)
        func read(_ process: CaptureProcess, _ project: String) -> EndpointReports {
            EndpointReports(secretReads: [SecretReadEvent(process: process, subject: "an .env file with keys (OpenAI)", path: project + "/.env", denied: false, at: Date(), place: project, startedBy: "/bin/zsh")])
        }
        model.receiveEndpointReports(read(node, "/Users/ann/shop"))
        #expect(model.securityAlerts.isEmpty && model.envFileReaders.isEmpty, "switched off")
        model.updateSettings(by: .user) { $0.envFileMode = .monitor }
        #expect(model.captureAccessConfig(ownTeamID: nil).envFileMode == .monitor)
        for report in [read(node, "/Users/ann/shop"), read(node, "/Users/ann/shop"), read(node, "/Users/ann/other"), read(editor, "/Users/ann/shop")] { model.receiveEndpointReports(report) }
        #expect(model.securityAlerts.count == 3 && model.secretReaders.isEmpty)
        #expect(model.envFileReaders.map(\.title) == ["E, /Users/ann/shop", "node, /Users/ann/other", "node, /Users/ann/shop"])
        for reader in model.envFileReaders where reader.place == "/Users/ann/shop" {
            #expect(model.setCaptureAccessRule(for: reader.process, allow: true, in: .envFiles, place: reader.place) == nil)
        }
        #expect(model.settings.envFileRules.map(\.place) == ["/Users/ann/shop", nil] && model.settings.secretAccessRules.isEmpty)
        #expect(model.envFileReaders.map { $0.isDecided(by: model.settings.envFileRules) } == [true, false, true])
        model.updateSettings(by: .user) { $0.secretAccessMode = .off }
        #expect(model.envFileReaders.isEmpty && model.captureAccessConfig(ownTeamID: nil).envFileMode == .off)
    }

    @Test func aSetupWithTooManyRulesIsToldOnceWithWhereToRemoveThem() {
        let model = model(), long = "/" + String(repeating: "\u{1}", count: 1000)
        let rules = (0..<200).map { CaptureAccessRule(path: "/\($0)" + long, allow: true) }
        model.updateSettings(by: .user) { $0.secretAccessMode = .monitor; $0.encryptionRules = [rules[0]]; $0.envFileRules = rules }
        #expect(model.lastError?.message.contains("Passwords and Keys") == true && model.lastError?.message.contains(CaptureAccessConfig.maximumEncodedSize.formatted()) == true)
        model.lastError = nil
        model.syncCaptureAccess()
        #expect(model.lastError == nil)
        model.updateSettings(by: .user) { $0.envFileRules = [] }
        model.updateSettings(by: .user) { $0.encryptionRules = rules }
        #expect(model.lastError != nil)
    }

    @Test func twoFormsOfALetterAreTwoProjects() {
        let model = model(), node = CaptureProcess(path: "/opt/homebrew/bin/node")
        #expect(model.setCaptureAccessRule(for: node, allow: true, in: .envFiles, place: "/Users/ann/caf\u{E9}") == nil)
        #expect(model.setCaptureAccessRule(for: node, allow: false, in: .envFiles, place: "/Users/ann/cafe\u{301}") == nil)
        #expect(model.settings.envFileRules.map(\.allow) == [false, true])
    }

    @Test func rulesThatWouldMakeThePolicyTooLongAreRefused() {
        let model = model()
        func long(_ number: Int) -> CaptureProcess { CaptureProcess(path: "/opt/\(number)/" + String(repeating: "\u{1}", count: 1000)) }
        var refusal: String?, added = 0
        while refusal == nil, added < 400 {
            refusal = model.setCaptureAccessRule(for: long(added), allow: false, in: .envFiles, place: "/Users/ann/" + String(repeating: "\u{1}", count: 1000))
            if refusal == nil { added += 1 }
        }
        #expect(refusal != nil && added > 50 && model.settings.envFileRules.count == added)
        let size = EndpointIPC.encode(model.captureAccessConfig(ownTeamID: nil))?.count ?? .max
        #expect(size <= CaptureAccessConfig.maximumSizeOfRules)
        model.settings.envFileRules += (1000..<1100).map { CaptureAccessRule(path: long($0).path, allow: true, place: long($0).path) }
        #expect(model.setCaptureAccessRule(for: long(1), allow: false, in: .envFiles, place: long(1).path) != nil)
        #expect(model.setCaptureAccessRule(for: long(1050), allow: false, in: .envFiles, place: long(1050).path) == nil)
        #expect(model.settings.envFileRules.first?.allow == false)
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
