import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Program menu of an alert") struct ProgramMenuTests {
    private let app = AppIdentity(name: "Tool", bundleID: "com.example.tool", path: "/Applications/Tool.app/Contents/MacOS/Tool",
                                  signing: .developer("Acme", team: "T1"))

    private final class Stopped { var calls: [(Int32, Bool)] = [] }

    private func model(runningAt path: String?, stopped: Stopped) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.processPath = { _ in path }
        m.stopProcess = { pid, force in stopped.calls.append((pid, force)); return true }
        return m
    }

    @Test(arguments: [false, true])
    func quitsTheProgramThatIsStillThere(force: Bool) throws {
        let stopped = Stopped()
        let m = try model(runningAt: app.path, stopped: stopped)
        m.quitProgram(app, pid: 500, force: force)
        #expect(stopped.calls.count == 1 && stopped.calls.first?.0 == 500 && stopped.calls.first?.1 == force)
    }

    @Test(arguments: [String?.none, "/bin/other"])
    func leavesAPidThatNowBelongsToSomethingElse(path: String?) throws {
        let stopped = Stopped()
        let m = try model(runningAt: path, stopped: stopped)
        m.quitProgram(app, pid: 500, force: true)
        #expect(stopped.calls.isEmpty && m.lastError != nil)
    }

    @Test func neverStopsSystemStartOrItself() throws {
        let stopped = Stopped()
        let m = try model(runningAt: app.path, stopped: stopped)
        m.quitProgram(app, pid: 1, force: true)
        m.quitProgram(app, pid: ProcessInfo.processInfo.processIdentifier, force: true)
        #expect(stopped.calls.isEmpty)
    }

    @Test func showsItsRulesAndConnections() throws {
        let m = try model(runningAt: nil, stopped: Stopped())
        m.showRules(of: app)
        #expect(m.route == .rules && m.searchText == "Tool")
        m.showMonitor(of: app)
        #expect(m.route == .networkMonitor && m.monitorFocusApp == app.ref() && m.searchText.isEmpty)
    }

    @Test func onlyAnApplicationBundleCanBeOpened() {
        #expect(AppModel.bundleURL(of: app)?.path == "/Applications/Tool.app")
        var plain = app
        plain.path = "/usr/local/bin/tool"
        #expect(AppModel.bundleURL(of: plain) == nil)
    }
}

@MainActor
@Suite("Deny and Quit") struct DenyAndQuitTests {
    private let app = AppIdentity(name: "Tool", bundleID: "com.example.tool", path: "/Applications/Tool.app/Contents/MacOS/Tool",
                                  signing: .developer("Acme", team: "T1"))

    private func model(outcome: AppModel.EndOutcome, ended: @escaping (ProcessExecution) -> Void) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.endExecution = { ended($0); return outcome }
        return m
    }

    private func alert(pid: Int32?, version: Int32?) -> PendingAlert {
        var alert = PendingAlert(app: app, endpoint: Endpoint(host: "example.com", ip: "93.184.216.34", port: 443, transport: .tcp), pid: pid)
        alert.pidVersion = version
        return alert
    }

    @Test func endsTheExecutionTheAlertNames() async throws {
        var ended: [ProcessExecution] = []
        let m = try model(outcome: .asked) { ended.append($0) }
        let pending = alert(pid: 500, version: 9)
        #expect(m.canDenyAndQuit(pending))
        await m.denyAndQuit(pending, decision: AlertDecision(action: .deny, serverScope: .host, portScope: .one, remember: .once))
        #expect(ended == [ProcessExecution(pid: 500, version: 9)])
        #expect(m.lastError == nil)
    }

    @Test func withoutThePidversionNothingIsQuit() async throws {
        var ended: [ProcessExecution] = []
        let m = try model(outcome: .asked) { ended.append($0) }
        let pending = alert(pid: 500, version: nil)
        #expect(!m.canDenyAndQuit(pending))
        await m.denyAndQuit(pending, decision: AlertDecision(action: .deny, serverScope: .host, portScope: .one, remember: .once))
        #expect(ended.isEmpty)
    }

    @Test(arguments: [AppModel.EndOutcome.gone, .otherUser, .refused])
    func saysWhyTheProgramStillRuns(outcome: AppModel.EndOutcome) async throws {
        let m = try model(outcome: outcome) { _ in }
        await m.denyAndQuit(alert(pid: 500, version: 9), decision: AlertDecision(action: .deny, serverScope: .host, portScope: .one, remember: .once))
        #expect(m.lastError != nil)
    }
}
