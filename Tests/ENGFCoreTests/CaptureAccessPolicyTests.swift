import Testing
import Foundation
@testable import ENGFCore

struct CaptureAccessPolicyTests {
    private let team = "ABCDE12345"
    private func config(_ mode: CaptureAccessMode, rules: [CaptureAccessRule] = []) -> CaptureAccessConfig {
        CaptureAccessConfig(mode: mode, rules: rules, ownTeamID: team, ownBundleID: "io.example.engf.app")
    }
    private let tcpdump = CaptureProcess(path: "/usr/sbin/tcpdump", signingID: "com.apple.tcpdump", teamID: nil, isPlatformBinary: true)
    private let wireshark = CaptureProcess(path: "/Applications/Wireshark.app/Contents/MacOS/Wireshark", signingID: "org.wireshark.Wireshark", teamID: "7Q6X8D6Q3Y",
                                           isHardenedRuntime: true, isNameProven: true)
    private let helper = CaptureProcess(path: "/Library/SystemExtensions/x/io.example.engf.app.filter", signingID: "io.example.engf.app.filter", teamID: "ABCDE12345", isNameProven: true)

    @Test func offAllowsEverythingAndReportsNothing() {
        let verdict = CaptureAccessPolicy.evaluate(wireshark, config: config(.off))
        #expect(verdict.decision == .allow && !verdict.isNotable)
    }

    @Test func enforceDeniesUnknownProgram() {
        let verdict = CaptureAccessPolicy.evaluate(wireshark, config: config(.enforce))
        #expect(verdict.decision == .deny && verdict.reason == .unknownProgram && verdict.isNotable)
    }

    @Test func monitorAllowsUnknownButFlagsIt() {
        let verdict = CaptureAccessPolicy.evaluate(wireshark, config: config(.monitor))
        #expect(verdict.decision == .allow && verdict.wouldDeny && verdict.isNotable)
    }

    @Test func theStarterIsReadOnlyWhenItDecides() {
        var known = tcpdump
        known.responsibility = .other(CaptureResponsible(path: "/bin/zsh", isPlatformBinary: true))
        for mode in [CaptureAccessMode.monitor, .enforce] {
            let engine = CaptureAccessEngine(config: config(mode))
            #expect(engine.needsResponsible(tcpdump))
            #expect(!engine.needsResponsible(known) && !engine.needsResponsible(wireshark) && !engine.needsResponsible(helper))
            #expect(engine.drainEvents().isEmpty)
        }
        #expect(!CaptureAccessEngine(config: config(.off)).needsResponsible(tcpdump))
        let ruled = config(.enforce, rules: [CaptureAccessRule(signingID: "com.apple.tcpdump", allow: false)])
        #expect(!CaptureAccessEngine(config: ruled).needsResponsible(tcpdump))
    }

    @Test func ownProgramsAreAllowedUnderEnforce() {
        let own = CaptureAccessPolicy.evaluate(helper, config: config(.enforce))
        #expect(own.decision == .allow && own.reason == .ownProgram && !own.isNotable)
    }

    @Test func ownIdentityNeedsTheTeamAndABoundary() {
        var other = helper; other.teamID = "ZZZZZZZZZZ"
        #expect(CaptureAccessPolicy.evaluate(other, config: config(.enforce)).decision == .deny)
        var lookalike = helper; lookalike.signingID = "io.example.engf.appevil"
        #expect(CaptureAccessPolicy.evaluate(lookalike, config: config(.enforce)).decision == .deny)
        let noTeam = CaptureAccessConfig(mode: .enforce, ownTeamID: nil, ownBundleID: "io.example.engf.app")
        #expect(CaptureAccessPolicy.evaluate(helper, config: noTeam).decision == .deny)
    }

    @Test func userAllowRuleBeatsEnforce() {
        let rule = CaptureAccessRule(signingID: "org.wireshark.Wireshark", teamID: "7Q6X8D6Q3Y", allow: true)
        let verdict = CaptureAccessPolicy.evaluate(wireshark, config: config(.enforce, rules: [rule]))
        #expect(verdict.decision == .allow && verdict.reason == .userRule && !verdict.isNotable)
    }

    @Test func userDenyRuleCanDenyAPlatformBinary() {
        let rule = CaptureAccessRule(signingID: "com.apple.tcpdump", allow: false)
        #expect(CaptureAccessPolicy.evaluate(tcpdump, config: config(.enforce, rules: [rule])).decision == .deny)
        let monitored = CaptureAccessPolicy.evaluate(tcpdump, config: config(.monitor, rules: [rule]))
        #expect(monitored.decision == .allow && monitored.wouldDeny)
    }

    @Test func signingIDAloneDoesNotMatchANonPlatformProgram() {
        var forged = wireshark; forged.signingID = "com.apple.tcpdump"; forged.teamID = nil
        let rule = CaptureAccessRule(signingID: "com.apple.tcpdump", allow: true)
        #expect(!rule.matches(forged))
    }

    @Test func emptyRuleMatchesNothingAndFirstMatchWins() {
        #expect(!CaptureAccessRule(allow: true).matches(wireshark))
        let rules = [CaptureAccessRule(path: wireshark.path, allow: false), CaptureAccessRule(path: wireshark.path, allow: true)]
        #expect(CaptureAccessPolicy.evaluate(wireshark, config: config(.enforce, rules: rules)).decision == .deny)
    }

    @Test func configDecodingRejectsOversizeAndGarbage() throws {
        let good = try JSONEncoder().encode(config(.enforce))
        #expect(CaptureAccessConfig(data: good)?.mode == .enforce)
        #expect(CaptureAccessConfig(data: Data("nope".utf8)) == nil)
        let many = config(.enforce, rules: (0..<501).map { CaptureAccessRule(path: "/p\($0)", allow: true) })
        #expect(CaptureAccessConfig(data: try JSONEncoder().encode(many)) == nil)
    }


    private func started(_ responsibility: CaptureResponsibility, launchedByLaunchd: Bool = false) -> CaptureProcess {
        var process = tcpdump
        process.responsibility = responsibility
        process.launchedByLaunchd = launchedByLaunchd
        process.runsAsRoot = true
        return process
    }

    private let terminal = CaptureResponsible(path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
                                              signingID: "com.apple.Terminal", isPlatformBinary: true, launchedByLaunchd: true)
    private let daemon = CaptureResponsible(path: "/usr/libexec/airportd", signingID: "com.apple.airport.airportd",
                                            isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true)
    private let engf = CaptureResponsible(path: "/Applications/eNGF.app/Contents/MacOS/eNGF", signingID: "io.example.engf.app",
                                          teamID: "ABCDE12345")

    @Test func tcpdumpThatEngfStartedIsItsOwn() {
        let verdict = CaptureAccessPolicy.evaluate(started(.other(engf)), config: config(.enforce))
        #expect(verdict.decision == .allow && verdict.reason == .ownProgram && !verdict.isNotable)
    }

    @Test func tcpdumpThatAnyOtherProgramStartedIsDeniedUnderEnforce() {
        let script = CaptureResponsible(path: "/Users/me/bin/sniff", signingID: "sniff")
        for responsible in [terminal, script] {
            let verdict = CaptureAccessPolicy.evaluate(started(.other(responsible)), config: config(.enforce))
            #expect(verdict.decision == .deny && verdict.reason == .untrustedLauncher && verdict.isNotable, "\(responsible.path)")
        }
    }

    @Test func tcpdumpWithAnUnknownLauncherIsReportedUnderMonitor() {
        let verdict = CaptureAccessPolicy.evaluate(started(.unknown), config: config(.monitor))
        #expect(verdict.decision == .allow && verdict.wouldDeny && verdict.isNotable && verdict.reason == .untrustedLauncher)
        #expect(CaptureAccessPolicy.evaluate(started(.unknown), config: config(.enforce)).decision == .deny)
    }

    @Test func appleDaemonsStayAllowed() {
        let verdict = CaptureAccessPolicy.evaluate(started(.other(daemon)), config: config(.enforce))
        #expect(verdict.decision == .allow && verdict.reason == .platformBinary && !verdict.isNotable)
        var airportd = started(.itself, launchedByLaunchd: true)
        airportd.path = daemon.path
        #expect(CaptureAccessPolicy.evaluate(airportd, config: config(.enforce)).decision == .allow)
    }

    @Test func aSelfResponsibleToolIsOnlyTrustedWhenLaunchdStartedIt() {
        #expect(CaptureAccessPolicy.evaluate(started(.itself), config: config(.enforce)).decision == .deny)
        var inApp = started(.itself, launchedByLaunchd: true)
        inApp.path = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
        #expect(CaptureAccessPolicy.evaluate(inApp, config: config(.enforce)).decision == .deny)
        var agent = started(.itself, launchedByLaunchd: true)
        agent.runsAsRoot = false
        #expect(CaptureAccessPolicy.evaluate(agent, config: config(.enforce)).decision == .deny)
        var cut = started(.itself, launchedByLaunchd: true)
        cut.pathIsExact = false
        #expect(CaptureAccessPolicy.evaluate(cut, config: config(.enforce)).decision == .deny)
    }

    @Test func aDaemonThatRunsUsersCommandsVouchesForNothing() {
        for path in ["/usr/sbin/cron", "/usr/libexec/atrun", "/usr/sbin/sshd", "/usr/libexec/sshd-session", "/usr/libexec/sshd-keygen-wrapper",
                     "/usr/libexec/tftpd", "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"] {
            let launcher = CaptureResponsible(path: path, isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true)
            #expect(!launcher.isAppleSystemProcess, "\(path)")
            #expect(CaptureAccessPolicy.evaluate(started(.other(launcher)), config: config(.enforce)).decision == .deny, "\(path)")
        }
    }

    @Test func aDaemonVouchesOnlyForAToolRunningAsRoot() {
        var asUser = started(.other(daemon))
        asUser.runsAsRoot = false
        let verdict = CaptureAccessPolicy.evaluate(asUser, config: config(.monitor))
        #expect(verdict.reason == .untrustedLauncher && verdict.isNotable && verdict.wouldDeny)
    }

    @Test func aSetuidRootLauncherIsNotASystemDaemon() {
        let agent = CaptureResponsible(path: "/usr/bin/some-setuid-tool", isPlatformBinary: true, launchedByLaunchd: true)
        #expect(!agent.isAppleSystemProcess)
    }

    @Test func aForgedOwnIdentityWithoutTheTeamIsNotOwn() {
        var forged = engf
        forged.teamID = "ZZZZZZZZZZ"
        #expect(CaptureAccessPolicy.evaluate(started(.other(forged)), config: config(.enforce)).decision == .deny)
    }

    @Test func aUserAllowRuleStillAllowsTcpdumpFromTerminal() {
        let rule = CaptureAccessRule(signingID: "com.apple.tcpdump", allow: true)
        #expect(CaptureAccessPolicy.evaluate(started(.other(terminal)), config: config(.enforce, rules: [rule])).decision == .allow)
    }


    @Test func teamAllowNeedsTheHardenedRuntime() {
        var injectable = wireshark
        injectable.isHardenedRuntime = false
        let byTeam = CaptureAccessRule(signingID: "org.wireshark.Wireshark", teamID: "7Q6X8D6Q3Y", allow: true)
        #expect(byTeam.matches(wireshark))
        #expect(!byTeam.matches(injectable))
        let withPath = CaptureAccessRule(signingID: "org.wireshark.Wireshark", teamID: "7Q6X8D6Q3Y", path: wireshark.path, allow: true)
        #expect(withPath.matches(injectable))
        #expect(CaptureAccessRule(signingID: "org.wireshark.Wireshark", teamID: "7Q6X8D6Q3Y", allow: false).matches(injectable))
    }

    @Test func pathRulesNeverMatchAnInexactPath() {
        var mangled = CaptureProcess(path: "/opt/t\u{FFFD}ol")
        let rule = CaptureAccessRule(path: mangled.path, allow: true)
        #expect(rule.matches(mangled))
        mangled.pathIsExact = false
        #expect(!rule.matches(mangled))
    }

    @Test func reportedPathsAreCutAndMarkedInexact() {
        let long = "/" + String(repeating: "\u{00E9}", count: 1_000)
        let reported = CaptureProcess(path: long, signingID: String(repeating: "s", count: 2_000)).reported
        #expect(reported.path.utf8.count <= CaptureProcess.maximumReportedLength && !reported.pathIsExact)
        #expect(reported.signingID?.utf8.count == CaptureProcess.maximumReportedLength)
        let short = CaptureProcess(path: "/opt/tool").reported
        #expect(short.path == "/opt/tool" && short.pathIsExact)
    }


    @Test func loweringTheModeWeakens() {
        #expect(config(.monitor).weakens(comparedTo: config(.enforce)))
        #expect(config(.off).weakens(comparedTo: config(.monitor)))
        #expect(!config(.enforce).weakens(comparedTo: config(.off)))
        #expect(!config(.enforce).weakens(comparedTo: config(.enforce)))
    }

    @Test func addingAllowOrRemovingDenyWeakens() {
        let allow = CaptureAccessRule(path: "/a", allow: true), deny = CaptureAccessRule(path: "/d", allow: false)
        #expect(config(.enforce, rules: [allow]).weakens(comparedTo: config(.enforce)))
        #expect(config(.enforce).weakens(comparedTo: config(.enforce, rules: [deny])))
        #expect(!config(.enforce, rules: [deny]).weakens(comparedTo: config(.enforce)))
        #expect(!config(.enforce).weakens(comparedTo: config(.enforce, rules: [allow])))
    }

    @Test func idsDoNotMatterOnlyContent() {
        let old = [CaptureAccessRule(path: "/a", allow: true)]
        let same = [CaptureAccessRule(path: "/a", allow: true)]
        #expect(!config(.enforce, rules: same).weakens(comparedTo: config(.enforce, rules: old)))
    }

    @Test func movingAnAllowAheadOfADenyWeakens() {
        let deny = CaptureAccessRule(path: "/x", allow: false), allow = CaptureAccessRule(signingID: "x", teamID: "T", allow: true)
        #expect(config(.enforce, rules: [allow, deny]).weakens(comparedTo: config(.enforce, rules: [deny, allow])))
        #expect(!config(.enforce, rules: [deny, allow]).weakens(comparedTo: config(.enforce, rules: [allow, deny])))
    }
}

struct CaptureAccessEngineTests {
    private let program = CaptureProcess(path: "/opt/tool", signingID: "tool", teamID: "T1", isNameProven: true)
    private func engine(_ mode: CaptureAccessMode) -> CaptureAccessEngine {
        CaptureAccessEngine(config: CaptureAccessConfig(mode: mode, ownTeamID: nil, ownBundleID: "io.example.engf.app"))
    }

    @Test func startsOffSoNothingIsBlockedBeforeThePolicyArrives() {
        let e = engine(.off)
        #expect(e.decide(program) == .allow)
        #expect(e.drainEvents().isEmpty)
    }

    @Test func noticesAreDeduplicatedPerProgramAndInterval() {
        let e = engine(.enforce)
        let t0 = Date(timeIntervalSince1970: 1_000)
        #expect(e.decide(program, at: t0) == .deny)
        _ = e.decide(program, at: t0.addingTimeInterval(5))
        #expect(e.drainEvents().count == 1)
        _ = e.decide(program, at: t0.addingTimeInterval(CaptureAccessEngine.noticeInterval + 1))
        let events = e.drainEvents()
        #expect(events.count == 1 && events[0].decision == .deny && events[0].enforced)
        #expect(e.drainEvents().isEmpty)
    }

    @Test func monitorEventsAreMarkedNotEnforced() {
        let e = engine(.monitor)
        #expect(e.decide(program) == .allow)
        #expect(e.drainEvents().first?.enforced == false)
    }

    @Test func queueAndDedupTableStayBounded() {
        let e = engine(.enforce)
        let t0 = Date(timeIntervalSince1970: 1_000)
        for i in 0..<2_000 {
            _ = e.decide(CaptureProcess(path: "/p/\(i)", signingID: "s\(i)", teamID: "T", isNameProven: true), at: t0.addingTimeInterval(Double(i) * 0.001))
        }
        #expect(e.drainEvents().count <= CaptureAccessEngine.queueCapacity)
    }

    @Test func updatingThePolicyAppliesToTheNextOpen() {
        let e = engine(.off)
        e.update(CaptureAccessConfig(mode: .enforce, ownTeamID: nil, ownBundleID: "io.example.engf.app"))
        #expect(e.decide(program) == .deny)
    }

    @Test func extensionIsNotEmbeddedInAPlainFolder() {
        #expect(!EndpointIPC.isEmbedded(in: URL(fileURLWithPath: NSTemporaryDirectory())))
    }
}
