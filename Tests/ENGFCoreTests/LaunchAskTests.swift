import Foundation
import Testing
@testable import ENGFCore

@Suite("Ask before downloaded programs open") struct LaunchAskTests {
    private static let hash = "00112233445566778899aabbccddeeff00112233"
    private static let sha = String(repeating: "ab", count: 32)

    private func policy(_ allowances: [LaunchAllowance] = [], asks: Bool = true) -> LaunchPolicy {
        LaunchPolicy(CaptureAccessConfig(ownTeamID: "OWN", ownBundleID: "io.example.engf.app", asksBeforeUnnotarized: asks, launchAllowances: allowances))
    }

    @Test(.timeLimit(.minutes(5))) func aPipeInPlaceOfTheFileHoldsNothingUp() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-launchpipe-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let pipe = folder.appendingPathComponent("job.sh").path
        try #require(mkfifo(pipe, 0o600) == 0)
        #expect(LaunchFiles.inspect(path: pipe, stamp: nil, hashUntil: .distantFuture) == .init(isSameFile: false, quarantine: .unknown))
        #expect(!LaunchFiles.isScript(path: pipe))
        #expect(LaunchFiles.sha256(path: pipe) == nil)
        let script = folder.appendingPathComponent("real.sh")
        try Data("#!/bin/sh\n".utf8).write(to: script)
        #expect(LaunchFiles.isScript(path: script.path) && LaunchFiles.sha256(path: script.path) != nil)
    }

    @Test func onlyWhatCannotBeNotarizedIsChecked() {
        let asking = policy()
        #expect(asking.check(codeHash: Self.hash, signingID: "a.out", teamID: nil, isPlatform: false) == .program)
        #expect(asking.check(codeHash: Self.hash, signingID: "com.example.tool", teamID: "T1", isPlatform: false) == .none)
        #expect(asking.check(codeHash: Self.hash, signingID: "com.example.tool", teamID: "T1", isPlatform: false, isValid: false) == .program)
        #expect(asking.check(codeHash: nil, signingID: "com.apple.zsh", teamID: nil, isPlatform: true) == .none)
        #expect(asking.check(codeHash: nil, signingID: "com.apple.zsh", teamID: nil, isPlatform: true, hasScript: true) == .script)
        #expect(asking.check(codeHash: nil, signingID: "io.example.engf.app", teamID: "OWN", isPlatform: false) == .none)
        #expect(policy(asks: false).check(codeHash: Self.hash, signingID: nil, teamID: nil, isPlatform: false, hasScript: true) == .none)
    }

    @Test func anAllowedProgramIsKnownByItsCodeHashAndAScriptByPathAndContents() {
        let allowed = policy([LaunchAllowance(kind: .program, value: Self.hash, name: "a.out"),
                              LaunchAllowance(kind: .file, value: "/Users/a/Downloads/x.sh", sha256: Self.sha, name: "x.sh")])
        #expect(allowed.check(codeHash: Self.hash, signingID: nil, teamID: nil, isPlatform: false) == .none)
        #expect(allowed.check(codeHash: "ff112233445566778899aabbccddeeff00112233", signingID: nil, teamID: nil, isPlatform: false) == .program)
        #expect(allowed.allowsFile(path: "/Users/a/Downloads/x.sh", sha256: Self.sha))
        #expect(!allowed.allowsFile(path: "/Users/a/Downloads/x.sh", sha256: String(repeating: "cd", count: 32)))
        #expect(!allowed.allowsFile(path: "/Users/a/Downloads/y.sh", sha256: Self.sha))
        #expect(allowed.check(codeHash: Self.hash, signingID: nil, teamID: nil, isPlatform: false, hasScript: true) == .script)
    }

    @Test func allowingOrTurningItOffWeakensThePolicy() {
        let none = policy(), one = policy([LaunchAllowance(kind: .program, value: Self.hash, name: "a.out")])
        #expect(one.weakens(comparedTo: none) && !none.weakens(comparedTo: one))
        #expect(policy(asks: false).weakens(comparedTo: none) && !none.weakens(comparedTo: policy(asks: false)))
    }

    @Test func implausibleAllowancesAndQuestionsAreRefused() throws {
        let config = CaptureAccessConfig(ownBundleID: "io.example.engf.app", asksBeforeUnnotarized: true,
                                         launchAllowances: [LaunchAllowance(kind: .file, value: "/x.sh", sha256: "short", name: "x.sh")])
        #expect(CaptureAccessConfig(data: try JSONEncoder().encode(config)) == nil)
        #expect(!LaunchQuestion(kind: .script, path: "relative.sh", at: Date()).isPlausible)
        #expect(LaunchQuestion(kind: .program, path: "/tmp/a.out", codeHash: Self.hash, at: Date()).isPlausible)
        #expect(!LaunchQuestion(kind: .program, path: "/tmp/a.out", codeHash: "abc", at: Date()).isPlausible)
    }

    @Test func filesAreHashedQuarantineIsReadAndScriptsAreRecognized() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let script = folder.appendingPathComponent("x.sh")
        try Data("#!/bin/sh\necho hi\n".utf8).write(to: script)
        #expect(LaunchFiles.isScript(path: script.path))
        var status = stat()
        #expect(lstat(script.path, &status) == 0 && LaunchFiles.isLocal(device: status.st_dev))
        #expect(LaunchFiles.sha256(path: script.path)?.count == 64)
        #expect(!LaunchFiles.isQuarantined(path: script.path))
        let value = Array("0081;00000000;Safari;".utf8)
        #expect(setxattr(script.path, "com.apple.quarantine", value, value.count, 0, 0) == 0)
        #expect(LaunchFiles.isQuarantined(path: script.path))
        let link = folder.appendingPathComponent("link.sh")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: script)
        #expect(LaunchFiles.sha256(path: link.path) == nil)
        #expect(!LaunchFiles.isScript(path: folder.appendingPathComponent("missing").path))
    }

    @Test func aQuestionBecomesAWarningThatSaysWhatWasStopped() {
        let program = LaunchQuestion(kind: .program, path: "/Users/a/Downloads/tool", codeHash: Self.hash, startedBy: "/bin/zsh", at: Date())
        let stopped = SystemNoticeFindings.finding(for: program, origin: DownloadOrigin(agent: "Safari", date: nil))
        #expect(stopped.kind == .launchAsked && stopped.severity == .warning)
        #expect(stopped.message == "eNGF stopped tool (not notarized) before it opened. It was downloaded with Safari. zsh started it.")
        var script = LaunchQuestion(kind: .script, path: "/Users/a/Downloads/x.sh", interpreter: "/bin/bash", sha256: Self.sha, at: Date())
        script.allowedWithoutApp = true
        #expect(SystemNoticeFindings.finding(for: script, origin: nil).message == "The script x.sh (run by bash) started while eNGF was not running.")
        #expect(LaunchAllowance(answering: script)?.kind == .file && LaunchAllowance(answering: program)?.value == Self.hash)
    }

    @Test func onlyAMissingAttributeCountsAsNotDownloaded() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("tool")
        try Data("x".utf8).write(to: file)
        #expect(LaunchFiles.quarantine(path: file.path) == .notDownloaded)
        #expect(LaunchFiles.quarantine(path: folder.appendingPathComponent("missing").path) == .unknown)
        let before = try #require(LaunchFiles.stamp(path: file.path))
        let value = Array("0081;00000000;Safari;".utf8)
        #expect(setxattr(file.path, "com.apple.quarantine", value, value.count, 0, 0) == 0)
        #expect(LaunchFiles.quarantine(path: file.path) == .downloaded)
        #expect(LaunchFiles.stamp(path: file.path) != before)
    }

    @Test func aScriptTooSlowToHashIsAskedAboutAndAllowedByItsStamp() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let script = folder.appendingPathComponent("big.sh")
        try Data("#!/bin/sh\n".utf8).write(to: script)
        #expect(LaunchFiles.sha256(path: script.path, until: .now()) == nil)
        let stamp = try #require(LaunchFiles.stamp(path: script.path))
        let question = LaunchQuestion(kind: .script, path: script.path, stamp: stamp, at: Date())
        let allowance = try #require(LaunchAllowance(answering: question))
        #expect(allowance.kind == .stamp && allowance.stamp == stamp)
        let policy = policy([allowance])
        #expect(policy.allowsStamp(path: script.path, stamp: stamp) && !policy.allowsStamp(path: script.path, stamp: stamp + "1"))
        var inexact = question
        inexact.isPathExact = false
        #expect(LaunchAllowance(answering: inexact) == nil)
    }

    @Test func readsWaitBrieflyForASlotAndASlowDeviceIsLeftAloneAtOnce() {
        let gate = LaunchReadGate()
        for _ in 0..<LaunchReadGate.width { #expect(gate.acquire(device: 1, until: Date())) }
        let start = Date()
        #expect(!gate.acquire(device: 2, until: start.addingTimeInterval(0.05)))
        #expect(Date().timeIntervalSince(start) >= 0.04)
        gate.markSlow(device: 1)
        #expect(gate.isSlow(device: 1) && !gate.isSlow(device: 2))
        #expect(!gate.acquire(device: 1, until: Date().addingTimeInterval(5)))
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) { gate.release() }
        #expect(gate.acquire(device: 2, until: Date().addingTimeInterval(5)))
        #expect(!gate.isSlow(device: 1, at: Date().addingTimeInterval(LaunchReadGate.pause + 1)))
    }

    @Test func aFileIsReadThroughOneDescriptorAndOnlyIfItIsTheOneStarted() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let script = folder.appendingPathComponent("x.sh")
        try Data("#!/bin/sh\necho hi\n".utf8).write(to: script)
        let value = Array("0081;00000000;Safari;".utf8)
        #expect(setxattr(script.path, "com.apple.quarantine", value, value.count, 0, 0) == 0)
        let stamp = try #require(LaunchFiles.stamp(path: script.path))
        let seen = LaunchFiles.inspect(path: script.path, stamp: stamp, hashUntil: .distantFuture)
        #expect(seen.isSameFile && seen.quarantine == .downloaded && seen.sha256 == LaunchFiles.sha256(path: script.path))
        try Data("#!/bin/sh\necho other\n".utf8).write(to: script)
        let swapped = LaunchFiles.inspect(path: script.path, stamp: stamp, hashUntil: .distantFuture)
        #expect(!swapped.isSameFile && swapped.sha256 == nil)
        let link = folder.appendingPathComponent("link.sh")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: script)
        #expect(!LaunchFiles.inspect(path: link.path, stamp: nil).isSameFile)
        let plain = folder.appendingPathComponent("plain")
        try Data("x".utf8).write(to: plain)
        let notDownloaded = LaunchFiles.inspect(path: plain.path, stamp: LaunchFiles.stamp(path: plain.path), hashUntil: .distantFuture)
        #expect(notDownloaded.quarantine == .notDownloaded && notDownloaded.sha256 == nil)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_DISK_IMAGE_TESTS"] == "1"))
    func everythingOnAQuarantinedVolumeIsADownload() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let source = folder.appendingPathComponent("src", isDirectory: true), mount = folder.appendingPathComponent("mnt").path
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("#!/bin/sh\n".utf8).write(to: source.appendingPathComponent("x.sh"))
        let image = folder.appendingPathComponent("q.dmg").path
        #expect(try Self.run("/usr/bin/hdiutil", ["create", "-quiet", "-srcfolder", source.path, "-volname", "engfq", "-format", "UDRO", image]))
        let value = Array("0081;00000000;Safari;".utf8)
        #expect(setxattr(image, "com.apple.quarantine", value, value.count, 0, 0) == 0)
        #expect(try Self.run("/usr/bin/hdiutil", ["attach", "-quiet", "-nobrowse", "-readonly", "-mountpoint", mount, image]))
        defer { _ = try? Self.run("/usr/bin/hdiutil", ["detach", "-quiet", "-force", mount]) }
        let file = mount + "/x.sh"
        #expect(getxattr(file, "com.apple.quarantine", nil, 0, 0, 0) < 0)
        #expect(LaunchFiles.inspect(path: file, stamp: LaunchFiles.stamp(path: file)).quarantine == .downloaded)
    }

    private static func run(_ tool: String, _ arguments: [String]) throws -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        try process.run()
        process.waitUntilExit()
        return process.terminationStatus == 0
    }

    @Test func eachVersionOfAFileIsAFindingOfItsOwn() {
        let first = LaunchQuestion(kind: .script, path: "/Users/a/Downloads/x.sh", sha256: Self.sha, at: Date())
        var second = first
        second.sha256 = String(repeating: "cd", count: 32)
        #expect(SystemNoticeFindings.finding(for: first, origin: nil).id != SystemNoticeFindings.finding(for: second, origin: nil).id)
        var remote = LaunchQuestion(kind: .script, path: "/Volumes/share/x.sh", stamp: "1:2:3.4:5", at: Date())
        remote.isOnNetworkVolume = true
        #expect(LaunchAllowance(answering: remote) == nil)
    }
}
