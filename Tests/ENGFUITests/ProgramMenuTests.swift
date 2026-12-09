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
