import CryptoKit
import Foundation
import Testing
@testable import ENGFUI

@Suite("Hosts file script") struct HostsScriptTests {
    private struct Run {
        var status: Int32
        var output: String
        var hosts: String
        var mode: Int
        var left: [String]
        var access: String
    }

    private static func run(_ path: String, _ arguments: [String]) throws -> (status: Int32, output: String) {
        let process = Process(), pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let output = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        process.waitUntilExit()
        return (process.terminationStatus, output)
    }

    private func install(_ text: String, change: (_ waiting: URL, _ hosts: URL) throws -> Void = { _, _ in }) throws -> Run {
        let files = FileManager.default
        let folder = files.temporaryDirectory.appendingPathComponent("engf-hosts-\(UUID().uuidString)")
        defer { try? files.removeItem(at: folder) }
        let system = folder.appendingPathComponent("it's etc"), hosts = system.appendingPathComponent("hosts")
        let waiting = folder.appendingPathComponent("waiting")
        try files.createDirectory(at: system, withIntermediateDirectories: true)
        try "before\n".write(to: hosts, atomically: false, encoding: .utf8)
        try text.write(to: waiting, atomically: false, encoding: .utf8)
        try change(waiting, hosts)
        let script = AppModel.hostsInstallScript(for: Data(text.utf8), waitingAt: waiting.path, target: hosts.path,
                                                 owner: "\(getuid()):\(getgid())")
        let result = try Self.run("/bin/sh", ["-c", script])
        return Run(status: result.status, output: result.output, hosts: try String(contentsOf: hosts, encoding: .utf8),
                   mode: try files.attributesOfItem(atPath: hosts.path)[.posixPermissions] as? Int ?? 0,
                   left: try files.contentsOfDirectory(atPath: system.path), access: try Self.run("/bin/ls", ["-le", hosts.path]).output)
    }

    @Test(arguments: ["10.0.0.1 intranet.example\n", "", "no newline"]) func writesTheTextItWasMadeFor(text: String) throws {
        let run = try install(text)
        #expect(run.status == 0 && run.output.isEmpty, "\(run.output)")
        #expect(run.hosts == text && run.mode == 0o644 && run.left == ["hosts"])
    }

    @Test(arguments: ["0.0.0.0 bank.example\n", "good\nand more\n", "", "g"]) func aSwappedFileChangesNothing(other: String) throws {
        let run = try install("good\n") { waiting, _ in try other.write(to: waiting, atomically: true, encoding: .utf8) }
        #expect(run.status != 0 && run.output.contains("changed by another program"), "\(run.output)")
        #expect(run.hosts == "before\n" && run.left == ["hosts"])
    }

    @Test(arguments: ["secret\n", nil]) func aSwappedSymlinkChangesNothing(linked: String?) throws {
        let run = try install("good\n") { waiting, _ in
            let other = waiting.deletingLastPathComponent().appendingPathComponent("other")
            try linked?.write(to: other, atomically: false, encoding: .utf8)
            try FileManager.default.removeItem(at: waiting)
            try FileManager.default.createSymbolicLink(at: waiting, withDestinationURL: other)
        }
        #expect(run.status != 0 && run.output.contains("changed by another program") && !run.output.contains("secret"), "\(run.output)")
        #expect(run.hosts == "before\n" && run.left == ["hosts"])
    }

    @Test func accessGivenToAnotherAccountStays() throws {
        let run = try install("good\n") { _, hosts in _ = try Self.run("/bin/chmod", ["+a", "daemon allow read,write,append", hosts.path]) }
        #expect(run.status == 0 && run.hosts == "good\n" && run.mode == 0o644, "\(run.output)")
        #expect(run.access.contains("0: user:daemon allow read,write,append"), "\(run.access)")
    }
}
