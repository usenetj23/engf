import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("System notices model") struct SystemNoticesModelTests {
    private let at = Date()

    private func model(notices: Bool = true) -> AppModel {
        let model = AppModel(store: try! Store(location: .memory))
        model.launchItemChanged = { _ in nil }
        model.updateSettings(by: .user) { $0.systemNoticesEnabled = notices; $0.fileProtectionMode = notices ? .monitor : .off }
        return model
    }

    private func item(_ name: String = "/Users/ann/Library/LaunchAgents/a.plist") -> SystemNotice {
        SystemNotice(kind: .launchItem, at: at, name: name, path: "/opt/agent", addedBy: "/opt/setup")
    }

    private func kinds(_ model: AppModel) -> [SecurityAlertKind] { model.securityAlerts.map(\.kind) }

    @Test func theExtensionStaysWhileAnySwitchIsOn() {
        let model = AppModel(store: try! Store(location: .memory))
        var sent: [CaptureAccessConfig?] = []
        model.onCaptureAccessChanged = { sent.append($0) }
        model.updateSettings(by: .user) { $0.captureAccessMode = .monitor }
        model.updateSettings(by: .user) { $0.systemNoticesEnabled = true }
        model.updateSettings(by: .user) { $0.captureAccessMode = .off }
        #expect(sent.last??.systemNotices == true && sent.last??.mode == .off)
        model.updateSettings(by: .user) { $0.systemNoticesEnabled = false }
        #expect(sent.count == 4 && sent.last! == nil)
    }

    @Test func aLaunchItemIsReportedOnceUnderItsProgram() {
        let model = model()
        model.receiveEndpointReports(EndpointReports(notices: [item()]))
        #expect(kinds(model) == [.launchItem] && model.securityAlerts.first?.appNames == ["agent"])
        model.receiveEndpointReports(EndpointReports(notices: [item()]))
        #expect(model.launchItems.known.count == 1)
    }

    @Test func anItemThatWasThereBeforeIsOnlyRemembered() {
        let model = model(), at = at
        model.launchItemChanged = { _ in at.addingTimeInterval(-86_400) }
        model.receiveEndpointReports(EndpointReports(notices: [item()]))
        #expect(kinds(model).isEmpty && model.launchItems.known.count == 1)
        model.launchItemChanged = { _ in at.addingTimeInterval(-5) }
        model.receiveEndpointReports(EndpointReports(notices: [item("/Library/LaunchDaemons/b.plist")]))
        #expect(kinds(model) == [.launchItem])
    }

    @Test func nothingIsRaisedWithTheSwitchesOff() {
        let model = model(notices: false)
        let change = FileProtectionEvent(process: CaptureProcess(path: "/opt/tool"), action: .write, path: "/x", denied: true, at: at)
        model.receiveEndpointReports(EndpointReports(fileChanges: [change], notices: [item()]))
        #expect(kinds(model).isEmpty)
    }

    @Test func aFileChangeNamesTheProgramAndWhatHappened() {
        let model = model()
        let change = FileProtectionEvent(process: CaptureProcess(path: "/opt/tool"), action: .write, path: "/x", denied: true, at: at)
        model.receiveEndpointReports(EndpointReports(fileChanges: [change]))
        #expect(kinds(model) == [.ownFilesTouched])
        #expect(model.securityAlerts.first?.message == "tool tried to write to /x. eNGF denied it.")
    }

    @Test func warningsReachTheProgramsNextAlert() {
        let model = model()
        let bundle = "/Applications/Odd.app"
        model.receiveEndpointReports(EndpointReports(notices: [SystemNotice(kind: .gatekeeperOverride, at: at, name: "Odd.app", path: bundle)]))
        func app(_ path: String) -> AppIdentity { AppIdentity(name: "Odd", path: path, signing: CodeSigning(kind: .unsigned)) }
        #expect(model.systemWarnings(for: app(bundle + "/Contents/MacOS/Odd")) == [.gatekeeperOverridden])
        #expect(model.systemWarnings(for: app("/Applications/Odd.app2/x")).isEmpty)
    }

    @Test func malwareOffersToBlockItsProgramOnce() throws {
        let model = model()
        model.receiveEndpointReports(EndpointReports(notices: [SystemNotice(kind: .malware, at: at, name: "Bad.A", path: "/opt/bad")]))
        let alert = try #require(model.securityAlerts.first { $0.kind == .malwareFound })
        let program = try #require(model.blockableProgram(of: alert))
        model.groups = [RuleGroup(name: "My Rules")]
        let before = model.rules.count
        model.blockProgram(program)
        model.blockProgram(program)
        #expect(alert.severity == .critical && model.isProgramBlocked(program) && model.rules.count == before + 1)
    }

    @Test func eachCapabilityShowsItsOwnState() {
        let model = model()
        #expect(model.endpointState(of: \.notices) == model.captureAccessState)
        model.setCaptureAccessState(.active)
        model.setEndpointCapabilities(EndpointCapabilities(protection: .failed, notices: .running))
        #expect(model.endpointState(of: \.notices) == .active)
        #expect(model.endpointState(of: \.protection) == CaptureAccessState(client: .failed))
    }
}

@MainActor
@Suite("Autostart watch model") struct AutostartWatchModelTests {
    @Test func aChangeIsAFindingOnlyWithTheSwitchOnAndKeepsTheExtension() {
        let model = AppModel(store: try! Store(location: .memory))
        var sent: [CaptureAccessConfig?] = []
        model.onCaptureAccessChanged = { sent.append($0) }
        let event = AutostartEvent(process: CaptureProcess(path: "/opt/dropper"), startedBy: "/bin/sh", place: .shellStartup,
                                   path: "/Users/ann/.zprofile", at: Date())
        model.receiveEndpointReports(EndpointReports(autostartChanges: [event]))
        #expect(model.securityAlerts.isEmpty)
        model.updateSettings(by: .user) { $0.autostartWatchEnabled = true }
        #expect((sent.last ?? nil)?.watchesAutostart == true)
        model.receiveEndpointReports(EndpointReports(autostartChanges: [event]))
        #expect(model.securityAlerts.map(\.kind) == [.autostartChanged] && model.securityAlerts.first?.appNames == ["dropper"])
        model.updateSettings(by: .user) { $0.autostartWatchEnabled = false }
        #expect(sent.last! == nil)
    }
}

@MainActor
@Suite("Telling launches model") struct TellingLaunchModelTests {
    @Test func aLaunchIsAFindingOnlyWithTheSwitchOnAndKeepsTheExtension() throws {
        let model = AppModel(store: try Store(location: .memory))
        var sent: [CaptureAccessConfig?] = []
        model.onCaptureAccessChanged = { sent.append($0) }
        let reports = EndpointReports(tellingLaunches: [TellingLaunchEvent(launch: .passwordDialog, startedBy: "/opt/dropper", at: Date())])
        model.receiveEndpointReports(reports)
        #expect(model.securityAlerts.isEmpty)
        model.updateSettings(by: .user) { $0.tellingLaunchesEnabled = true }
        #expect((sent.last ?? nil)?.watchesTellingLaunches == true)
        model.receiveEndpointReports(reports)
        #expect(model.securityAlerts.map(\.kind) == [.tellingLaunch] && model.securityAlerts.first?.appNames == ["dropper"])
        model.updateSettings(by: .user) { $0.tellingLaunchesEnabled = false }
        #expect(sent.last! == nil)
    }
}

@MainActor
@Suite("Programs that may not open, in the app") struct LaunchControlModelTests {
    @Test func appleProgramsGetNoRuleAndTheSwitchNeedsTheExtension() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        #expect(model.addLaunchRule(forProgramAt: "/bin/ls", kind: .codeHash, allow: false) != nil)
        #expect(model.settings.launchRules.isEmpty && !model.usesEndpointExtension)
        model.updateSettings { $0.launchBlockingEnabled = true }
        #expect(model.usesEndpointExtension && model.captureAccessConfig(ownTeamID: nil).blocksLaunches)
    }

    @Test func aNewDoNotOpenRuleIsAFindingAnExceptionIsNot() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        let deny = LaunchRule(kind: .team, value: "T1", name: "Tool", allow: false)
        model.updateSettings { $0.launchBlockingEnabled = true; $0.launchRules = [deny, LaunchRule(kind: .team, value: "T2", name: "Other", allow: true)] }
        #expect(model.securityAlerts.map(\.kind) == [.launchRuleAdded])
        model.updateSettings { $0.launchRules.append(LaunchRule(kind: .team, value: "T1", name: "Tool again", allow: false)) }
        #expect(model.securityAlerts.count == 1)
    }

    @Test func aStoppedLaunchIsAFindingWhileTheSwitchIsOn() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        let reports = EndpointReports(launchDenials: [LaunchDenial(path: "/Applications/Tool.app/Contents/MacOS/Tool", at: Date())])
        model.receiveEndpointReports(reports)
        #expect(model.securityAlerts.isEmpty)
        model.updateSettings { $0.launchBlockingEnabled = true }
        model.receiveEndpointReports(reports)
        #expect(model.securityAlerts.map(\.kind) == [.launchStopped])
    }

    @Test func aDownloadStoppedToAskIsAWarningTheUserCanAllow() async throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let script = folder.appendingPathComponent("x.sh")
        try Data("#!/bin/sh\necho hi\n".utf8).write(to: script)
        let sha = try #require(LaunchFiles.sha256(path: script.path))
        let reports = EndpointReports(launchQuestions: [LaunchQuestion(kind: .script, path: script.path, interpreter: "/bin/sh", sha256: sha, at: Date())])
        model.receiveEndpointReports(reports)
        #expect(model.securityAlerts.isEmpty)
        model.updateSettings { $0.launchAskEnabled = true }
        #expect(model.usesEndpointExtension && model.captureAccessConfig(ownTeamID: nil).asksBeforeUnnotarized)
        model.receiveEndpointReports(reports)
        let alert = try #require(model.securityAlerts.first)
        let question = try #require(model.askedLaunch(of: alert))
        #expect(alert.kind == .launchAsked && question.path == script.path)
        let allowance = try await AppModel.launchAllowance(for: question).get()
        #expect(model.allowLaunch(allowance) == nil && model.allowLaunch(allowance) == nil)
        let allowed = try #require(model.settings.launchAllowances.first)
        #expect(model.settings.launchAllowances.count == 1 && allowed.kind == .file && allowed.value == script.path)
        #expect(LaunchPolicy(model.captureAccessConfig(ownTeamID: nil)).allowsFile(path: script.path, sha256: allowed.sha256 ?? ""))
        let newer = LaunchQuestion(kind: .script, path: script.path, interpreter: "/bin/sh", sha256: String(repeating: "cd", count: 32), at: Date())
        model.receiveEndpointReports(EndpointReports(launchQuestions: [newer]))
        #expect(model.askedLaunch(of: alert)?.sha256 == sha)
        #expect(model.securityAlerts.filter { $0.kind == .launchAsked }.count == 2)
        try Data("#!/bin/sh\nrm -rf ~\n".utf8).write(to: script)
        #expect(await AppModel.launchAllowance(for: question) == .failure(.changed))
    }

    @Test func anAllowanceThatWasNotSavedSaysSo() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        let question = LaunchQuestion(kind: .script, path: "/tmp/x.sh", interpreter: "/bin/sh", sha256: String(repeating: "ab", count: 32), at: Date())
        let allowance = try #require(LaunchAllowance(answering: question))
        model.updateSettings { $0.settingsEditingProtected = true }
        model.lockSettings()
        #expect(model.allowLaunch(allowance)?.contains("locked") == true && model.settings.launchAllowances.isEmpty)
        model.unlockSettings()
        model.inputGuard.start { true }
        #expect(model.allowLaunch(allowance) == nil && model.settings.launchAllowances.count == 1)
    }

    @Test func aRuleRefusedByTheSettingsLockSaysSo() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let tool = folder.appendingPathComponent("tool").path
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: tool)
        let sign = try Process.run(URL(fileURLWithPath: "/usr/bin/codesign"), arguments: ["-f", "-s", "-", tool])
        sign.waitUntilExit()
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.updateSettings { $0.settingsEditingProtected = true }
        model.lockSettings()
        #expect(model.addLaunchRule(forProgramAt: tool, kind: .codeHash, allow: false)?.contains("locked") == true)
        #expect(model.settings.launchRules.isEmpty)
        model.unlockSettings()
        #expect(model.addLaunchRule(forProgramAt: tool, kind: .codeHash, allow: false) == nil && model.settings.launchRules.count == 1)
    }

    @Test func aFileThatRanAndIsThenStoppedIsStillSaidToHaveRun() throws {
        let model = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        model.updateSettings { $0.launchAskEnabled = true }
        var question = LaunchQuestion(kind: .script, path: "/tmp/x.sh", interpreter: "/bin/sh", sha256: String(repeating: "ab", count: 32), at: Date())
        model.receiveEndpointReports(EndpointReports(launchQuestions: [question]))
        #expect(model.securityAlerts.first?.message.contains("not running") == false)
        question.allowedWithoutApp = true
        model.receiveEndpointReports(EndpointReports(launchQuestions: [question]))
        question.allowedWithoutApp = false
        for _ in 0..<2 {
            model.receiveEndpointReports(EndpointReports(launchQuestions: [question]))
            let message = try #require(model.securityAlerts.first).message
            #expect(message.contains("stopped the script x.sh") && message.contains("It had started before, while eNGF was not running."))
        }
        #expect(model.securityAlerts.count == 1)
    }
}
