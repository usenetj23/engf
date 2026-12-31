import Foundation
import Testing
@testable import ENGFCore

@Suite("Programs that may not open") struct LaunchControlTests {
    private static let hash = "00112233445566778899aabbccddeeff00112233"
    private let tool = AppIdentity(name: "Tool", bundleID: "com.example.tool", path: "/Applications/Tool.app/Contents/MacOS/Tool",
                                   signing: CodeSigning(kind: .developerID, signerName: "Acme", teamID: "T1", cdhash: hash, identifier: "com.example.tool"))

    private func config(_ rules: [LaunchRule], blocks: Bool = true) -> CaptureAccessConfig {
        CaptureAccessConfig(ownTeamID: "OWN", ownBundleID: "io.example.engf.app", blocksLaunches: blocks, launchRules: rules)
    }

    private func rule(_ kind: LaunchRule.Kind, allow: Bool = false) throws -> LaunchRule {
        try LaunchRule.make(for: tool, kind: kind, allow: allow, ownTeamID: "OWN", ownBundleID: "io.example.engf.app").get()
    }

    @Test func aRuleNamesTheProgramTheWayTheUserChose() throws {
        #expect(try rule(.codeHash).value == Self.hash)
        let byID = try rule(.signingID)
        #expect(byID.value == "com.example.tool" && byID.teamID == "T1")
        #expect(try rule(.team).value == "T1")
    }

    @Test func appleEngfAndUnsignedProgramsGetNoRuleTheyCannotHave() {
        let ls = AppIdentity(name: "ls", path: "/bin/ls", signing: CodeSigning(kind: .appleSystem, identifier: "com.apple.ls"))
        #expect(LaunchRule.make(for: ls, kind: .codeHash, allow: false, ownTeamID: "OWN", ownBundleID: "io.example.engf.app") == .failure(.appleProgram))
        let own = AppIdentity(name: "eNGF", bundleID: "io.example.engf.app", path: "/Applications/eNGF.app/Contents/MacOS/eNGF",
                              signing: CodeSigning(kind: .developerID, teamID: "OWN", cdhash: Self.hash, identifier: "io.example.engf.app"))
        #expect(LaunchRule.make(for: own, kind: .team, allow: false, ownTeamID: "OWN", ownBundleID: "io.example.engf.app") == .failure(.ownProgram))
        let adHoc = AppIdentity(name: "a.out", path: "/tmp/a.out", signing: CodeSigning(kind: .adHoc, cdhash: Self.hash))
        #expect(LaunchRule.make(for: adHoc, kind: .team, allow: false, ownTeamID: "OWN", ownBundleID: "io.example.engf.app") == .failure(.noTeam))
        #expect((try? LaunchRule.make(for: adHoc, kind: .codeHash, allow: false, ownTeamID: "OWN", ownBundleID: "io.example.engf.app").get()) != nil)
    }

    @Test func theMostSpecificRuleDecides() throws {
        let policy = LaunchPolicy(config([try rule(.team), try rule(.signingID, allow: true)]))
        #expect(policy.decide(codeHash: Self.hash, signingID: "com.example.tool", teamID: "T1", isPlatform: false) == LaunchVerdict(denies: false, reason: .allowRule))
        #expect(policy.decide(codeHash: nil, signingID: "com.example.other", teamID: "T1", isPlatform: false) == LaunchVerdict(denies: true, reason: .denyRule))
        let build = LaunchPolicy(config([try rule(.codeHash), try rule(.signingID, allow: true)]))
        #expect(build.decide(codeHash: Self.hash, signingID: "com.example.tool", teamID: "T1", isPlatform: false).denies)
        #expect(policy.decide(codeHash: nil, signingID: "com.apple.ls", teamID: nil, isPlatform: true).reason == .exempt)
        #expect(LaunchPolicy(config([try rule(.team)], blocks: false)).decide(codeHash: nil, signingID: nil, teamID: "T1", isPlatform: false).reason == .off)
    }

    @Test func lettingMoreStartNeedsAnAdministrator() throws {
        let before = config([try rule(.team)])
        #expect(config([try rule(.team)], blocks: false).weakens(comparedTo: before))
        #expect(config([]).weakens(comparedTo: before))
        #expect(config([try rule(.team), try rule(.signingID, allow: true)]).weakens(comparedTo: before))
        #expect(!config([try rule(.team), try rule(.codeHash)]).weakens(comparedTo: before))
        #expect(!before.weakens(comparedTo: config([])))
        #expect(!before.appliesTheSamePolicy(as: config([])))
    }

    @Test func aPolicyFromAnEarlierBuildHasNoLaunchRules() throws {
        let old = #"{"mode":"off","rules":[],"ownBundleID":"x"}"#
        let decoded = try #require(CaptureAccessConfig(data: Data(old.utf8)))
        #expect(!decoded.blocksLaunches && decoded.launchRules.isEmpty && decoded.isOff)
        var tooLong = try rule(.signingID)
        tooLong.value = String(repeating: "a", count: 2000)
        let data = try JSONEncoder().encode(config([tooLong]))
        #expect(CaptureAccessConfig(data: data) == nil)
    }

    @Test func aFileLetThroughIsReportedAlsoRightAfterItWasStopped() {
        let engine = LaunchEngine(config: config([]))
        let at = Date(timeIntervalSince1970: 1000)
        var question = LaunchQuestion(kind: .script, path: "/tmp/x.sh", interpreter: "/bin/sh", sha256: String(repeating: "ab", count: 32), at: at)
        engine.noteQuestion(question, at: at)
        engine.noteQuestion(question, at: at.addingTimeInterval(5))
        question.allowedWithoutApp = true
        engine.noteQuestion(question, at: at.addingTimeInterval(10))
        engine.noteQuestion(question, at: at.addingTimeInterval(15))
        #expect(engine.drainQuestions().map(\.allowedWithoutApp) == [false, true])
    }

    @Test func theEngineSaysWhenCachedAnswersGoAndReportsOnceAMinute() throws {
        let engine = LaunchEngine(config: config([]))
        #expect(engine.update(config: config([try rule(.team)])))
        #expect(!engine.update(config: config([try rule(.team)])))
        let at = Date(timeIntervalSince1970: 1000)
        for offset in [0.0, 10, 70] {
            engine.noteDenied({ LaunchDenial(path: "/Applications/Tool.app/Contents/MacOS/Tool", at: at) }, key: "tool", at: at.addingTimeInterval(offset))
        }
        #expect(engine.drain().count == 2)
    }

    @Test func reportsCarryStoppedLaunchesAndRefuseImplausibleOnes() throws {
        let reports = EndpointReports(launchDenials: [LaunchDenial(path: "/tmp/x", teamID: "T1", startedBy: "/bin/zsh", at: Date(timeIntervalSince1970: 5))])
        let data = try JSONEncoder().encode(reports)
        #expect(EndpointIPC.decodeReports(data)?.launchDenials.first?.path == "/tmp/x")
        let empty = EndpointReports(launchDenials: [LaunchDenial(path: "", at: Date())])
        #expect(EndpointIPC.decodeReports(try JSONEncoder().encode(empty)) == nil)
        let finding = SystemNoticeFindings.finding(for: reports.launchDenials[0], program: "x")
        #expect(finding.kind == .launchStopped && finding.severity == .info && finding.message.contains("zsh"))
    }

    @Test func aHandlerKnowsWhenItAnsweredFromAReplacedPolicy() throws {
        let engine = LaunchEngine(config: config([]))
        let before = engine.snapshot
        engine.update(config: config([]))
        #expect(engine.isCurrent(before.generation))
        engine.update(config: config([try rule(.team)]))
        #expect(!engine.isCurrent(before.generation) && engine.isCurrent(engine.snapshot.generation))
        #expect(engine.snapshot.policy.decide(codeHash: nil, signingID: nil, teamID: "T1", isPlatform: false).denies)
    }

    @Test func theDataVolumeIsNeverMutedAsApples() {
        for path in ["/System/Volumes/Data/Users/a/tool", "/System/Volumes/Preboot/x", "/Users/a/tool", "/opt/homebrew/bin/x"] {
            #expect(!LaunchPolicy.appleOnlyPrefixes.contains { path.hasPrefix($0) }, "\(path)")
        }
        #expect(LaunchPolicy.appleOnlyPrefixes.allSatisfy { $0.hasSuffix("/") && $0 != "/System/" })
        #expect(LaunchPolicy.appleOnlyPrefixes.contains { "/System/Library/CoreServices/Finder.app".hasPrefix($0) })
    }

    @Test func anAddedDoNotOpenIsAFinding() throws {
        let finding = SystemNoticeFindings.finding(forAdded: try rule(.team), at: Date())
        #expect(finding.kind == .launchRuleAdded && finding.severity == .info && finding.message == "Acme may no longer open (by team).")
    }
}

@Suite("Launch control benchmark", .enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"))
struct LaunchControlBenchmark {
    @Test func perDecision() {
        let rules = (0..<500).map { n in
            LaunchRule(kind: [.codeHash, .signingID, .team][n % 3], value: n % 3 == 0 ? String(format: "%040x", n) : "id\(n)",
                       teamID: n % 3 == 1 ? "T\(n)" : nil, name: "p\(n)")
        }
        let policy = LaunchPolicy(CaptureAccessConfig(ownTeamID: "OWN", ownBundleID: "x", blocksLaunches: true, launchRules: rules))
        let hash = [UInt8](repeating: 7, count: 20), id = Array("com.example.tool".utf8), team = Array("T9999".utf8)
        let clock = ContinuousClock(), started = clock.now
        let count = 1_000_000
        var denied = 0
        hash.withUnsafeBytes { h in
            id.withUnsafeBytes { i in
                team.withUnsafeBytes { t in
                    for _ in 0..<count where policy.decide(codeHash: h, signingID: i, teamID: t, isPlatform: false, isValid: true, isProven: true).denies { denied += 1 }
                }
            }
        }
        let elapsed = started.duration(to: clock.now)
        let nanoseconds = (Double(elapsed.components.seconds) * 1e9 + Double(elapsed.components.attoseconds) / 1e9) / Double(count)
        print(String(format: "== launch control, 500 rules: %.0f ns per decision (%d denied)", nanoseconds, denied))
    }
}
