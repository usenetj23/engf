import Foundation
import Testing
@testable import ENGFCore

@Suite("Telling launches of macOS's tools") struct TellingLaunchTests {
    private func matches(_ path: String, _ arguments: [String]) -> TellingLaunch? {
        guard var matcher = Array(path.utf8).withUnsafeBytes({ TellingLaunch.Matcher(path: $0) }) else { return nil }
        for argument in arguments where Array(argument.utf8).withUnsafeBytes({ matcher.matches($0) }) { return matcher.launch }
        return nil
    }

    @Test func eachToolIsToldByItsArguments() {
        #expect(matches("/usr/bin/osascript", ["-e", "display dialog \"Password\" default answer \"\" with hidden answer"]) == .passwordDialog)
        #expect(matches("/usr/sbin/spctl", ["--master-disable"]) == .gatekeeperOff)
        #expect(matches("/usr/sbin/systemsetup", ["-f", "-setremotelogin", "on"]) == .remoteLoginOn)
        #expect(matches("/usr/bin/dscl", [".", "-authonly", "ann", "secret"]) == .passwordTried)
        #expect(matches("/usr/bin/osascript", ["-e", "beep"]) == nil)
        #expect(matches("/usr/sbin/systemsetup", ["-setremotelogin", "off"]) == nil)
        #expect(matches("/usr/bin/curl", ["--master-disable"]) == nil)
        #expect(matches("", []) == nil)
    }

    @Test(arguments: TellingLaunch.allCases) func everyToolIsKnown(_ launch: TellingLaunch) {
        #expect(Array(launch.tool.utf8).withUnsafeBytes { TellingLaunch.Matcher(path: $0) }?.launch == launch)
        #expect(FileManager.default.isExecutableFile(atPath: launch.tool))
    }

    @Test func oneReportAMinuteForEachLaunchAndProgram() {
        let engine = TellingLaunchEngine(), now = Date()
        engine.note(.passwordDialog, startedBy: "/bin/sh", responsible: "/Applications/Bad.app/Contents/MacOS/Bad", at: now)
        engine.note(.passwordDialog, startedBy: "/bin/zsh", responsible: "/Applications/Bad.app/Contents/MacOS/Bad", at: now.addingTimeInterval(5))
        engine.note(.passwordTried, startedBy: "/bin/sh", responsible: "/bin/sh", at: now)
        #expect(engine.drain().map(\.program) == ["/Applications/Bad.app/Contents/MacOS/Bad", "/bin/sh"])
        engine.note(.passwordDialog, startedBy: "/bin/sh", responsible: "/Applications/Bad.app/Contents/MacOS/Bad", at: now.addingTimeInterval(61))
        #expect(engine.drain().count == 1)
    }

    @Test func theFindingNamesTheProgramAndNeverTheArguments() {
        let event = TellingLaunchEvent(launch: .passwordDialog, startedBy: "/bin/sh", responsible: "/Applications/Bad.app/Contents/MacOS/Bad", at: Date())
        let finding = SystemNoticeFindings.finding(for: event, program: "Bad")
        #expect(finding.kind == .tellingLaunch && finding.severity == .warning && finding.appNames == ["Bad"])
        #expect(finding.message == "Bad asked for a password in a window of its own, through sh and osascript.")
        let alone = SystemNoticeFindings.finding(for: TellingLaunchEvent(launch: .gatekeeperOff, startedBy: "/usr/bin/sudo", at: Date()), program: "sudo")
        #expect(alone.message == "sudo asked macOS to turn Gatekeeper off, through spctl.")
        let item = SystemNoticeFindings.finding(for: TellingLaunchEvent(launch: .passwordDialog, startedBy: "/usr/libexec/xpcproxy", at: Date()), program: "xpcproxy")
        #expect(item.message == "A launch item asked for a password in a window of its own, through osascript." && item.appNames.isEmpty)
    }

    @Test func reportsAndPolicyCrossTheBoundary() throws {
        let event = TellingLaunchEvent(launch: .remoteLoginOn, startedBy: "/bin/sh", at: Date(timeIntervalSince1970: 1_800_000_000))
        let sent = EndpointReports(tellingLaunches: [event])
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(sent))) == sent)
        #expect(!sent.isEmpty && sent.halves.flatMap(\.tellingLaunches) == [event])
        let long = TellingLaunchEvent(launch: .remoteLoginOn, startedBy: String(repeating: "a", count: 100_000), at: Date())
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(EndpointReports(tellingLaunches: [long])))) == nil)
        let on = CaptureAccessConfig(ownBundleID: "x", watchesTellingLaunches: true), off = CaptureAccessConfig(ownBundleID: "x")
        #expect(!on.isOff && off.isOff && !on.appliesTheSamePolicy(as: off))
        #expect(CaptureAccessConfig(data: Data(#"{"mode":"off","rules":[],"ownBundleID":"x"}"#.utf8))?.watchesTellingLaunches == false)
    }
}
