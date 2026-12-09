import Foundation
import Testing
@testable import ENGFCore

@Suite("Live capture script") struct LiveCaptureScriptTests {
    private func run(_ body: String) throws -> (status: Int32, seconds: TimeInterval)? {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("capture-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let tool = folder.appendingPathComponent("tool")
        try "#!/bin/sh\n\(body)\n".write(to: tool, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)

        let shell = try LiveCapture.shellCommand(spec: CaptureSpec(seconds: 1), path: folder.appendingPathComponent("out.pcap").path,
                                                 user: "ana", stopFile: folder.appendingPathComponent("stop").path,
                                                 tool: LiveCapture.shellQuoted(tool.path))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", shell]
        let started = Date()
        try process.run()
        while process.isRunning, Date().timeIntervalSince(started) < 15 { usleep(50_000) }
        guard !process.isRunning else {
            process.terminate()
            return nil
        }
        return (process.terminationStatus, Date().timeIntervalSince(started))
    }

    @Test func endsACaptureThatIgnoresTheRequestToStop() throws {
        let result = try #require(try run("trap '' INT TERM\ni=0; while [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done"))
        #expect(result.status == 0, "a capture that had to be killed is still a capture")
        #expect(result.seconds < 10)
    }

    @Test func endsACaptureThatStopsWhenAsked() throws {
        let result = try #require(try run("trap 'exit 0' TERM\ni=0; while [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done"))
        #expect(result.status == 0)
    }

    @Test func reportsACaptureThatFailedToStart() throws {
        let result = try #require(try run("exit 3"))
        #expect(result.status == 3)
    }

    @Test func theStopFileEndsACaptureEarly() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("capture-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let tool = folder.appendingPathComponent("tool")
        try "#!/bin/sh\ntrap 'echo \"7 packets captured\" >&2; exit 0' TERM\ni=0; while [ $i -lt 200 ]; do sleep 0.1; i=$((i+1)); done\n"
            .write(to: tool, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)
        let stop = folder.appendingPathComponent("stop")

        let shell = try LiveCapture.shellCommand(spec: CaptureSpec(seconds: 60), path: folder.appendingPathComponent("o.pcap").path,
                                                 user: "ana", stopFile: stop.path, tool: LiveCapture.shellQuoted(tool.path))
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", shell]
        let output = Pipe()
        process.standardOutput = output
        let started = Date()
        try process.run()
        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { try? Data().write(to: stop) }
        process.waitUntilExit()
        #expect(Date().timeIntervalSince(started) < 15)
        #expect(process.terminationStatus == 0)
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        #expect(text.contains("7 packets captured"), "tcpdump's counters come back to the app")
    }
}
