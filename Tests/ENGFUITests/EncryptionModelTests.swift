import Darwin
import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Programs paused for encrypting files") struct EncryptionModelTests {
    private func model() throws -> AppModel {
        let model = AppModel(store: try Store(location: .memory))
        model.programState = { _ in .stopped }
        return model
    }

    private func event(paused: Bool = true, pid: Int32 = 4242, version: Int32 = 7, at: Date = Date()) -> EncryptionEvent {
        EncryptionEvent(process: CaptureProcess(path: "/opt/locker", pid: pid), pidVersion: version, user: 501, files: 5, path: "/Users/ann/Documents/a.txt",
                        isPaused: paused, at: at)
    }

    @Test func theSwitchReachesTheExtensionAndTheReportIsAFinding() throws {
        let model = try model()
        var sent: [CaptureAccessConfig?] = []
        model.onCaptureAccessChanged = { sent.append($0) }
        model.receiveEndpointReports(EndpointReports(encryptions: [event(paused: false)]))
        #expect(model.securityAlerts.isEmpty)
        model.updateSettings(by: .user) { $0.encryptionMode = .monitor }
        #expect((sent.last ?? nil)?.encryptionMode == .monitor)
        model.receiveEndpointReports(EndpointReports(encryptions: [event(paused: false)]))
        let alert = try #require(model.securityAlerts.first)
        #expect(alert.kind == .filesEncrypted && alert.severity == .critical && alert.appNames == ["locker"])
        #expect(alert.message == "locker replaced 5 files with data that looks encrypted, the last one in /Users/ann/Documents. eNGF did not stop it.")
        #expect(model.pausedProgram(of: alert) == nil)
        model.updateSettings(by: .user) { $0.encryptionMode = .off }
        #expect(sent.last! == nil)
    }

    @Test func aPausedProgramGoesOnOrIsEnded() throws {
        for (signal, isResume) in [(SIGCONT, true), (SIGKILL, false)] {
            let model = try model()
            var sent: [(ProcessExecution, Int32)] = []
            model.signalProgram = { sent.append(($0, $1)); return 0 }
            model.updateSettings(by: .user) { $0.encryptionMode = .enforce }
            model.receiveEndpointReports(EndpointReports(encryptions: [event()]))
            let alert = try #require(model.securityAlerts.first)
            let paused = try #require(model.pausedProgram(of: alert))
            #expect(sent.isEmpty)
            #expect((isResume ? model.resumeProgram(paused) : model.endPausedProgram(paused)) == nil)
            #expect(sent.map(\.1) == [signal] && sent.first?.0 == ProcessExecution(pid: 4242, version: 7) && model.pausedPrograms.isEmpty)
            model.setPausedPrograms([paused])
            #expect(model.pausedPrograms.isEmpty)
        }
    }

    @Test func aRefusalKeepsItAndAnEndedProgramIsForgotten() throws {
        let model = try model()
        model.updateSettings(by: .user) { $0.encryptionMode = .enforce }
        model.receiveEndpointReports(EndpointReports(encryptions: [event()]))
        let paused = try #require(model.pausedPrograms.first)
        model.signalProgram = { _, _ in EPERM }
        #expect(model.resumeProgram(paused) != nil && model.pausedPrograms.count == 1)
        model.signalProgram = { _, _ in ESRCH }
        #expect(model.resumeProgram(paused) == nil && model.pausedPrograms.isEmpty)
    }

    @Test func switchingOffWaitsForTheExtension() throws {
        let model = try model()
        var sent: [Int32] = []
        model.signalProgram = { sent.append($1); return 0 }
        model.updateSettings(by: .user) { $0.encryptionMode = .enforce }
        model.setCaptureAccessInForce(model.captureAccessConfig(ownTeamID: nil))
        model.receiveEndpointReports(EndpointReports(encryptions: [event()]))
        model.updateSettings(by: .user) { $0.encryptionMode = .off }
        #expect(sent.isEmpty && model.pausedPrograms.count == 1)
        model.setCaptureAccessInForce(nil)
        #expect(sent == [SIGCONT] && model.pausedPrograms.isEmpty)
    }

    @Test func whatIsStillPausedIsAlwaysShown() throws {
        let model = try model()
        var isStopped = true
        model.programState = { _ in isStopped ? .stopped : .running }
        model.updateSettings(by: .user) {
            $0.encryptionMode = .enforce
            $0.alertsIgnoredKinds = [SecurityAlertKind.filesEncrypted.rawValue]
            $0.alertsClearedAt = Date()
        }
        model.setPausedPrograms([event(at: Date(timeIntervalSinceNow: -200_000))])
        let alert = try #require(model.securityAlerts.first)
        #expect(model.pausedProgram(of: alert) != nil)
        isStopped = false
        model.refreshSecurityIntelligence(now: Date())
        #expect(model.pausedPrograms.isEmpty && model.securityAlerts.isEmpty)
    }

    @Test func alwaysAllowLeavesItToTheExtensionAndSaysWhenLocked() throws {
        let model = try model()
        var sent: [Int32] = []
        model.signalProgram = { sent.append($1); return 0 }
        model.updateSettings(by: .user) { $0.encryptionMode = .enforce }
        model.receiveEndpointReports(EndpointReports(encryptions: [event()]))
        let paused = try #require(model.pausedPrograms.first)
        #expect(model.allowPausedProgram(paused) == nil && model.settings.encryptionRules.map(\.path) == ["/opt/locker"] && sent.isEmpty)
    }
}
