import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite("Running processes")
struct RunningProcessTests {
    @Test func thisProcessIsReadWithItsExecutionAndPath() throws {
        let own = try #require(RunningProcess.read(pid: getpid()))
        let token = try #require(RunningProcess.auditToken(pid: getpid()))
        #expect(own.pid == getpid() && own.version == audit_token_to_pidversion(token))
        #expect(own.program.path == AppIdentityResolver.executablePath(pid: getpid()))
        #expect(!own.program.launchedByLaunchd)
        #expect(own.program.runsAsRoot == (getuid() == 0))
    }

    @Test func anAppleToolIsAPlatformBinaryButNoDaemon() throws {
        let tool = Process()
        tool.executableURL = URL(fileURLWithPath: "/bin/sleep")
        tool.arguments = ["30"]
        try tool.run()
        defer { tool.terminate() }
        let read = try #require(RunningProcess.read(pid: tool.processIdentifier))
        #expect(read.program.path == "/bin/sleep" && read.program.signingID == "com.apple.sleep")
        #expect(read.program.isPlatformBinary && !read.program.launchedByLaunchd && !read.program.isAppleSystemProcess)
    }

    @Test func anOrphanIsNotTakenForSomethingLaunchdStarted() throws {
        let shell = Process(), output = Pipe()
        shell.executableURL = URL(fileURLWithPath: "/bin/sh")
        shell.arguments = ["-c", "/bin/sleep 30 >/dev/null 2>&1 & echo $!"]
        shell.standardOutput = output
        try shell.run()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        shell.waitUntilExit()
        let pid = try #require(Int32(text.trimmingCharacters(in: .whitespacesAndNewlines)))
        defer { kill(pid, SIGKILL) }
        var info = proc_bsdshortinfo()
        let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
        try #require(proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size && info.pbsi_ppid == 1)
        #expect(try #require(RunningProcess.read(pid: pid)).program.launchedByLaunchd == false)
    }

    @Test func programsLaunchdStartedAreRecognised() {
        let all = RunningProcess.all()
        #expect(all.contains { $0.pid == getpid() })
        #expect(Set(all.map(\.pid)).count == all.count)
        #expect(all.contains { $0.program.launchedByLaunchd && $0.program.isPlatformBinary })
    }

    @Test func aProcessThatIsGoneIsUnknown() throws {
        let tool = Process()
        tool.executableURL = URL(fileURLWithPath: "/usr/bin/true")
        try tool.run()
        tool.waitUntilExit()
        #expect(RunningProcess.read(pid: tool.processIdentifier) == nil)
        #expect(RunningProcess.read(pid: 0) == nil && RunningProcess.read(pid: -1) == nil)
    }

    @Test(arguments: [(UInt32(0x10301), true), (0x10101, true), (0x10201, true),
                      (0x10001, false),
                      (0x10300, false),
                      (0x00301, false),
                      (0x10010001, false)])
    func hardenedNeedsAValidEnforcedSignature(flags: UInt32, hardened: Bool) {
        #expect(CodeSigningFlags.isHardened(flags) == hardened)
    }
}

@Suite("Endpoint Security events")
struct EndpointEventsTests {
    @Test func gapsInTheSequenceAreCounted() {
        let loss = EventLossCounter()
        #expect(loss.received(40) == 0 && loss.received(41) == 0 && loss.total == 0)
        #expect(loss.received(45) == 3 && loss.received(46) == 0 && loss.received(48) == 1)
        #expect(loss.total == 4)
    }

    @Test func aNewClientStartsOverWithoutALoss() {
        let loss = EventLossCounter()
        loss.received(100)
        #expect(loss.received(0) == 0 && loss.received(1) == 0 && loss.total == 0)
    }

    @Test func onlyOneAnswerIsGiven() async {
        let answer = SingleAnswer()
        let claims = await withTaskGroup(of: Bool.self) { group in
            for _ in 0..<64 { group.addTask { answer.claim() } }
            return await group.reduce(0) { $0 + ($1 ? 1 : 0) }
        }
        #expect(claims == 1)
    }

    @Test(arguments: [(UInt64(60), UInt64(55)), (15, 12), (10, 8), (4, 3), (2, 1), (0, 0)])
    func theFallbackLeavesOneToFiveSeconds(remaining: UInt64, delay: UInt64) {
        #expect(EndpointDeadline.fallbackDelay(remaining: remaining * 1_000_000_000) == delay * 1_000_000_000)
    }
}
