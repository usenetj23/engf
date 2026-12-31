import Foundation
import os
import Testing
@testable import ENGFCore

@Suite("Proof of a signature's names") struct SignatureProofTests {
    private static let valid: UInt32 = 0x1

    @Test func theKernelAnswersFirst() {
        let proof = SignatureProof { _, _ in Issue.record("read a file"); return true }
        func known(_ category: UInt32, flags: UInt32 = Self.valid, isPlatform: Bool = false, hasTeam: Bool = true) -> Bool? {
            proof.known(flags: flags, isPlatform: isPlatform, hasTeam: hasTeam, category: category, hash: "00", at: 0)
        }
        #expect(known(6) == true && known(4) == true && known(10) == false && known(7) == false && known(0) == nil && known(99) == nil)
        #expect(known(10, isPlatform: true) == true && known(6, hasTeam: false) == false)
        #expect(known(6, flags: 0) == false && known(6, flags: 0, isPlatform: true) == false && known(6, flags: 0x1000_0000) == true)
        #expect(proof.known(flags: Self.valid, isPlatform: false, hasTeam: true, category: 0, hash: nil, at: 0) == false)
    }

    @Test func aCheckIsRememberedByTheCodeHash() {
        let read = OSAllocatedUnfairLock(initialState: [String]())
        let proof = SignatureProof { path, hash in read.withLock { $0.append(path) }; return hash == "good" }
        func known(_ hash: String, at now: TimeInterval) -> Bool? { proof.known(flags: Self.valid, isPlatform: false, hasTeam: true, category: 0, hash: hash, at: now) }
        #expect(known("good", at: 0) == nil && known("bad", at: 0) == nil)
        #expect(proof.check(path: "/a", hash: "good", at: 0) && proof.check(path: "/b", hash: "good", at: 9) && !proof.check(path: "/c", hash: "bad", at: 0))
        #expect(read.withLock { $0 } == ["/a", "/c"])
        #expect(known("good", at: 1e9) == true && known("bad", at: 59) == false && known("bad", at: 61) == nil && known("other", at: 0) == nil)
    }

    @Test(.timeLimit(.minutes(5))) func aNameInASignatureByNobodyIsNone() throws {
        let program = FileManager.default.temporaryDirectory.appendingPathComponent("engf-named-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: program) }
        try PipeInPlaceOfProgramTests.waiting.get().write(to: program)
        try #require(chmod(program.path, 0o755) == 0)
        for (url, arguments, isProven) in [(program, [], false), (URL(fileURLWithPath: "/bin/sleep"), ["50"], true)] as [(URL, [String], Bool)] {
            let process = try Process.run(url, arguments: arguments)
            defer { process.terminate() }
            let token = try #require(RunningProcess.auditToken(pid: process.processIdentifier)), read = try #require(RunningProcess.read(pid: process.processIdentifier))
            let flags = try #require(CodeSignature.kernelStatus(token: token)), path = read.program.path
            #expect(CodeSignature.kernelSigningID(token: token) != nil && (read.program.signingID != nil) == isProven)
            #expect(SignatureProof.known(token, flags: flags, hasTeam: true) == isProven && read.unchecked == nil)
            #expect(CodeSignature.onDisk(path, holding: try #require(CodeSignature.kernelHash(token: token)))?.isVerified == isProven)
        }
    }

    @Test func withoutAWordOnItANameIsOnlyAClaim() throws {
        let allow = CaptureAccessRule(signingID: "org.a", teamID: "T", allow: true), deny = CaptureAccessRule(signingID: "org.a", teamID: "T", allow: false)
        func process(_ isNameProven: Bool?) -> CaptureProcess { CaptureProcess(path: "/a", signingID: "org.a", teamID: "T", isHardenedRuntime: true, isNameProven: isNameProven) }
        #expect([true, false, nil].map { allow.matches(process($0)) } == [true, false, false] && [true, false, nil].allSatisfy { deny.matches(process($0)) })
        let old = try JSONSerialization.data(withJSONObject: ["path": "/a", "isPlatformBinary": false, "isHardenedRuntime": true, "launchedByLaunchd": false,
                                                              "runsAsRoot": false, "responsibility": ["unknown": [String: String]()], "pathIsExact": true])
        #expect(try JSONDecoder().decode(CaptureProcess.self, from: old).isNameProven == nil)
        let policy = LaunchPolicy(CaptureAccessConfig(ownBundleID: "x", blocksLaunches: true, launchRules: [
            LaunchRule(kind: .team, value: "T", name: "T"), LaunchRule(kind: .signingID, value: "org.a", teamID: "T", name: "A", allow: true)], asksBeforeUnnotarized: true))
        #expect([true, false].map { policy.decide(codeHash: nil, signingID: "org.a", teamID: "T", isPlatform: false, isProven: $0).denies } == [false, true])
        #expect([true, false].map { policy.check(codeHash: nil, signingID: "org.a", teamID: "T", isPlatform: false, isProven: $0) } == [.none, .program])
    }
}
