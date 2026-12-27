import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite("A pipe in place of a program") struct PipeInPlaceOfProgramTests {
    private func folder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-programpipe-\(UUID().uuidString)").resolvingSymlinksInPath()
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    @Test(.timeLimit(.minutes(1))) func aFileThatIsAPipeHasNoSignatureAndNoSlices() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let pipe = folder.appendingPathComponent("tool").path
        try #require(mkfifo(pipe, 0o600) == 0)
        #expect(CodeSignature.slices(of: pipe).offsets.isEmpty)
        #expect(CodeSignature.fileHash(pipe, slice: nil) == nil)
        #expect(AppIdentityResolver().identity(executablePath: pipe).signing.kind == .unsigned)
    }

    @Test(.timeLimit(.minutes(1))) func aRunningProgramWhoseFileBecameAPipeHoldsNothingUp() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        let program = folder.appendingPathComponent("sleeper")
        try FileManager.default.copyItem(at: URL(fileURLWithPath: "/bin/sleep"), to: program)
        let sign = try Process.run(URL(fileURLWithPath: "/usr/bin/codesign"), arguments: ["-f", "-s", "-", program.path])
        sign.waitUntilExit()
        try #require(sign.terminationStatus == 0)
        let process = try Process.run(program, arguments: ["50"])
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: process.processIdentifier))
        #expect(AppIdentityResolver().identity(auditToken: token, fallbackName: "gone").name == "sleeper")
        try FileManager.default.removeItem(at: program)
        try #require(mkfifo(program.path, 0o600) == 0)
        let resolver = AppIdentityResolver()
        #expect(resolver.identity(auditToken: token, fallbackName: "gone").name == "gone")
        #expect(resolver.runningIdentity(pid: process.processIdentifier) == nil)
    }
}
