import Testing
import Foundation
@testable import ENGFCore

struct CaptureAccessPolicyTests {
    private let team = "ABCDE12345"
    private func config(_ mode: CaptureAccessMode, rules: [CaptureAccessRule] = []) -> CaptureAccessConfig {
        CaptureAccessConfig(mode: mode, rules: rules, ownTeamID: team, ownBundleID: "io.example.engf.app")
    }
    private let tcpdump = CaptureProcess(path: "/usr/sbin/tcpdump", signingID: "com.apple.tcpdump", teamID: nil, isPlatformBinary: true)
    private let wireshark = CaptureProcess(path: "/Applications/Wireshark.app/Contents/MacOS/Wireshark", signingID: "org.wireshark.Wireshark", teamID: "7Q6X8D6Q3Y")
    private let helper = CaptureProcess(path: "/Library/SystemExtensions/x/io.example.engf.app.filter", signingID: "io.example.engf.app.filter", teamID: "ABCDE12345")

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

    @Test func platformBinariesAndOwnProgramsAreAllowedUnderEnforce() {
        #expect(CaptureAccessPolicy.evaluate(tcpdump, config: config(.enforce)).decision == .allow)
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
}

struct CaptureAccessEngineTests {
    private let program = CaptureProcess(path: "/opt/tool", signingID: "tool", teamID: "T1")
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
            _ = e.decide(CaptureProcess(path: "/p/\(i)", signingID: "s\(i)", teamID: "T"), at: t0.addingTimeInterval(Double(i) * 0.001))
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
