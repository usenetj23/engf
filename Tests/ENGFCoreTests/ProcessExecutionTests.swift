import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite("Quitting one execution by pid and pidversion") struct ProcessExecutionTests {
    private let tool = AppIdentity(name: "Tool", bundleID: "com.example.tool", path: "/Applications/Tool.app/Contents/MacOS/Tool",
                                   signing: .developer("Acme", team: "T1"))

    private func refusal(_ app: AppIdentity, pid: Int32? = 500, version: Int32? = 7, ownTeam: String? = "OWN",
                         bundlePath: String = "/Applications/eNGF.app") -> QuitRefusal? {
        QuitPolicy.refusal(app: app, pid: pid, pidVersion: version, ownPID: 400, ownTeamID: ownTeam, ownBundleID: "io.example.engf.app",
                           ownBundlePath: bundlePath)
    }

    @Test func quitsAnotherDevelopersProgram() {
        #expect(refusal(tool) == nil)
    }

    @Test func needsTheExecutionNotOnlyThePid() {
        #expect(refusal(tool, version: nil) == .unknownExecution)
        #expect(refusal(tool, pid: nil) == .unknownExecution)
    }

    @Test(arguments: [Int32(0), 1, 400])
    func neverTheKernelLaunchdOrItself(pid: Int32) {
        #expect(refusal(tool, pid: pid) == .system)
    }

    @Test func neverApplesOwnPrograms() {
        let curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .appleSystem, identifier: "com.apple.curl"))
        #expect(refusal(curl) == .appleProgram)
    }

    @Test func neverEngfByTeamAndIdentifierOrByItsBundle() {
        let filter = AppIdentity(name: "Filter", bundleID: "io.example.engf.app.filter", path: "/Library/SystemExtensions/x/filter",
                                 signing: .developer("Me", team: "OWN"))
        #expect(refusal(filter) == .ownProgram)
        var other = filter
        other.signing = .developer("Someone", team: "T9")
        #expect(refusal(other) == nil)
        let helper = AppIdentity(name: "Helper", path: "/Applications/eNGF.app/Contents/MacOS/helper", signing: CodeSigning(kind: .adHoc))
        #expect(refusal(helper, ownTeam: nil) == .ownProgram)
    }

    @Test func aWrongPidversionNeverReachesTheProcess() throws {
        let child = Process()
        child.executableURL = URL(fileURLWithPath: "/bin/sleep")
        child.arguments = ["30"]
        try child.run()
        defer { if child.isRunning { child.terminate() } }
        let token = try #require(RunningProcess.auditToken(pid: child.processIdentifier))
        let version = audit_token_to_pidversion(token)
        let wrong = ProcessExecution(pid: child.processIdentifier, version: version &+ 1)
        #expect(wrong.users() == nil)
        #expect(wrong.terminate() == ESRCH)
        #expect(child.isRunning)
        let right = ProcessExecution(pid: child.processIdentifier, version: version)
        #expect(right.users()?.real == getuid())
        #expect(right.terminate() == 0)
        child.waitUntilExit()
        #expect(child.terminationReason == .uncaughtSignal && child.terminationStatus == SIGTERM)
        #expect(right.terminate() == ESRCH)
    }
}
