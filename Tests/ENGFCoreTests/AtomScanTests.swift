import Foundation
import os
import Testing
@testable import ENGFCore

struct AtomScanTests {
    private let hash = String(repeating: "a", count: 64)

    private func line(_ fields: String) -> Data {
        Data(#"{"path":"/Applications/X.app/Contents/MacOS/X","sha256":"\#(hash)",\#(fields)}"#.utf8 + [0x0a])
    }

    @Test func readsAScanThroughTheLibrary() throws {
        let output = line(#""decision":"block","severity":"suspicious","reason":"Posts data","findings":[{"id":"a/b","desc":"Pipes fetch to shell"}],"traits_at":"1970-01-02T00:00:00Z","schema":9"#)
        let report = try #require(AtomScanReport(output: output, exitCode: 2, sha256: hash))
        #expect(report.verdict == .suspicious && report.isWarning)
        #expect(report.reason == "Posts data" && report.findings == ["Pipes fetch to shell"])
        #expect(report.rulesAt == Date(timeIntervalSince1970: 86_400))
    }

    @Test func missingRulesNeverReadAsClean() throws {
        let report = try #require(AtomScanReport(output: line(#""decision":"allow","severity":"benign""#), exitCode: 4, sha256: hash))
        #expect(report.verdict == .rulesMissing && report.title == "Rules incomplete" && !report.isWarning)
        #expect(try #require(AtomScanReport(output: Data(), exitCode: 4, sha256: hash)).verdict == .rulesMissing)
    }

    @Test func aCleanLineNeedsACleanExitCode() throws {
        #expect(try #require(AtomScanReport(output: line(#""decision":"allow","severity":"benign""#), exitCode: 0, sha256: hash)).verdict == .benign)
        #expect(try #require(AtomScanReport(output: line(#""decision":"allow","severity":"benign""#), exitCode: -2, sha256: hash)).verdict == .failed)
    }

    @Test func outputAboutAnotherFileIsRefused() {
        #expect(AtomScanReport(output: line(#""decision":"allow","severity":"benign""#), exitCode: 0, sha256: String(repeating: "b", count: 64)) == nil)
        #expect(AtomScanReport(output: Data("not json".utf8), exitCode: 0, sha256: hash) == nil)
    }

    @Test func runsOnlyAtomdriftsNotarizedAtomscan() throws {
        #expect(AtomScanner.isTrusted("/bin/ls") == nil)
        let script = FileManager.default.temporaryDirectory.appendingPathComponent("atomscan-\(UUID().uuidString)")
        try Data("#!/bin/sh\necho {}\n".utf8).write(to: script)
        defer { try? FileManager.default.removeItem(at: script) }
        #expect(AtomScanner.isTrusted(script.path) == nil)
        #expect(AtomScanner.arguments == ["--offline", "-f", "json", "fs", "--"])
    }

    @Test func passesNoSettingOfENGFsEnvironment() {
        let environment = AtomScanner.environment(home: "/Users/x")
        #expect(environment["HOME"] == "/Users/x" && environment["PATH"] == "/usr/bin:/bin:/usr/sbin:/sbin")
        #expect(!environment.keys.contains { $0.hasPrefix("SCAN_LLM") || $0 == "SCAN_TOKEN" || $0 == "SCAN_FEED" })
    }

    @Test func looksInTheInstallPlaces() {
        let places = AtomScanner.candidates(home: "/Users/x")
        #expect(places.first == "/Users/x/.cargo/bin/atomscan" && places.contains("/opt/homebrew/bin/atomscan"))
        #expect(places.allSatisfy { $0.hasPrefix("/") && $0.hasSuffix("/atomscan") })
        #expect(!places.contains { $0.contains("..") })
    }

    @Test func anUntrustedCopyIsRefusedAndAQuarantinedOneSaysSo() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("atomscan-home-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: home) }
        #expect(throws: AtomScanFailure.notInstalled) { try AtomScanner.trusted(home: home.path, shared: []) }
        let bin = home.appendingPathComponent(".cargo/bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let file = bin.appendingPathComponent("atomscan")
        try Data("#!/bin/sh\n".utf8).write(to: file)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: file.path)
        #expect(AtomScanner.installed(home: home.path, shared: []).count == 1)
        #expect(throws: AtomScanFailure.notTrusted(isQuarantined: false)) { try AtomScanner.trusted(home: home.path, shared: []) }
        let flag = "0081;00000000;Test;"
        #expect(setxattr(file.path, "com.apple.quarantine", flag, flag.utf8.count, 0, 0) == 0)
        #expect(throws: AtomScanFailure.notTrusted(isQuarantined: true)) { try AtomScanner.trusted(home: home.path, shared: []) }
    }

    @Test func failuresHaveTheirOwnWords() {
        #expect(AtomScanFailure.toolError.message.contains("rules update"))
        #expect(AtomScanFailure.notTrusted(isQuarantined: true).message.contains("open it once in Terminal"))
        #expect(!AtomScanFailure.notTrusted(isQuarantined: false).message.contains("Terminal"))
    }

    @Test func aSwappedFileIsStoppedBeforeItRuns() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("atomscan-run-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let marker = folder.appendingPathComponent("ran").path, script = folder.appendingPathComponent("atomscan").path
        try Data("#!/bin/sh\ntouch '\(marker)'\n".utf8).write(to: URL(fileURLWithPath: script))
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: script)
        await #expect(throws: AtomScanFailure.notTrusted(isQuarantined: false)) {
            try await AtomScanner.run((script, String(repeating: "0", count: 40)), [], home: folder.path)
        }
        #expect(!FileManager.default.fileExists(atPath: marker))
    }

    private func script(_ body: String) throws -> (folder: URL, path: String) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("atomscan-run-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let path = folder.appendingPathComponent("atomscan").path
        try Data("#!/bin/sh\n\(body)\n".utf8).write(to: URL(fileURLWithPath: path))
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: path)
        return (folder, path)
    }

    @Test func aConfirmedChildRunsWithItsArgumentsAndGivesItsOutputAndExitCode() async throws {
        let (folder, path) = try script(#"printf '%s|' "$@"; printf '%s' "$SCAN_LLM"; exit 2"#)
        defer { try? FileManager.default.removeItem(at: folder) }
        let (output, exitCode) = try await AtomScanner.run((path, ""), AtomScanner.arguments + ["/x"], home: folder.path) { _, _ in true }
        #expect(String(decoding: output, as: UTF8.self) == "--offline|-f|json|fs|--|/x|" && exitCode == 2)
    }

    @Test func aSignalIsAFailureNotAVerdict() async throws {
        let (folder, path) = try script("kill -HUP $$")
        defer { try? FileManager.default.removeItem(at: folder) }
        await #expect(throws: AtomScanFailure.stoppedUnexpectedly) {
            try await AtomScanner.run((path, ""), [], home: folder.path) { _, _ in true }
        }
    }

    @Test func cancellingStopsAChildThatWasPaused() async throws {
        let (folder, path) = try script("touch \"$HOME/runs\"\nsleep 20")
        defer { try? FileManager.default.removeItem(at: folder) }
        let child = OSAllocatedUnfairLock<pid_t>(initialState: 0)
        let task = Task { try await AtomScanner.run((path, ""), [], home: folder.path) { pid, _ in child.withLock { $0 = pid }; return true } }
        let marker = folder.appendingPathComponent("runs").path
        for _ in 0..<500 where !FileManager.default.fileExists(atPath: marker) { try await Task.sleep(for: .milliseconds(20)) }
        let pid = child.withLock { $0 }
        try #require(pid > 0 && FileManager.default.fileExists(atPath: marker))
        kill(pid, SIGSTOP)
        try await Task.sleep(for: .milliseconds(300))
        let start = ContinuousClock.now
        task.cancel()
        let guardian = Task { try await Task.sleep(for: .seconds(12)); kill(pid, SIGKILL) }
        defer { guardian.cancel() }
        await #expect(throws: AtomScanFailure.cancelled) { try await task.value }
        #expect(ContinuousClock.now - start < .seconds(10))
        #expect(kill(pid, 0) == -1)
    }

    @Test func cancellingStopsTheChild() async throws {
        let (folder, path) = try script("sleep 30")
        defer { try? FileManager.default.removeItem(at: folder) }
        let task = Task { try await AtomScanner.run((path, ""), [], home: folder.path) { _, _ in true } }
        try await Task.sleep(for: .milliseconds(300))
        let start = ContinuousClock.now
        task.cancel()
        await #expect(throws: AtomScanFailure.cancelled) { try await task.value }
        #expect(ContinuousClock.now - start < .seconds(15))
    }
}
