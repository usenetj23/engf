import CryptoKit
import Foundation
import Testing
@testable import ENGFCore

struct InterpreterScriptTests {
    @Test func onlyThePlainFormNamesAScript() {
        #expect(InterpreterScript.argument(["python3", "job.py", "-v"], executable: "/usr/bin/python3") == "job.py")
        #expect(InterpreterScript.argument(["python3", "-c", "x", "job.py"], executable: "/usr/bin/python3") == nil)
        #expect(InterpreterScript.argument(["java", "-jar", "a.jar"], executable: "/usr/bin/java") == "a.jar")
        #expect(InterpreterScript.argument(["java", "Main"], executable: "/usr/bin/java") == nil)
        #expect(InterpreterScript.argument(["python3", "-u", "-IB", "job.py"], executable: "/usr/bin/python3") == "job.py")
        #expect(InterpreterScript.argument(["python3", "-um", "pip"], executable: "/usr/bin/python3") == nil)
        #expect(InterpreterScript.argument(["python3", "-m", "pip"], executable: "/usr/bin/python3") == nil)
        #expect(InterpreterScript.argument(["bash", "-eux", "run.sh"], executable: "/bin/bash") == "run.sh")
        #expect(InterpreterScript.argument(["bash", "-lc", "run.sh"], executable: "/bin/bash") == nil)
        #expect(InterpreterScript.argument(["node", "--no-warnings", "a.js"], executable: "/usr/local/bin/node") == "a.js")
        #expect(InterpreterScript.argument(["node", "-r", "evil.js", "a.js"], executable: "/usr/local/bin/node") == nil)
        #expect(InterpreterScript.argument(["node", "--require=evil.js", "a.js"], executable: "/usr/local/bin/node") == nil)
        #expect(InterpreterScript.isInterpreter("/opt/homebrew/bin/python3.13"))
        #expect(InterpreterScript.isInterpreter("/x/Python.app/Contents/MacOS/Python"))
        #expect(!InterpreterScript.isInterpreter("/usr/bin/nodeadm"))
    }

    @Test func aRunningShellNamesItsScriptAndTheHashFollowsTheContents() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-script-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("wait.sh")
        try Data("read line\n".utf8).write(to: file)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["wait.sh"]
        process.currentDirectoryURL = folder
        process.standardInput = Pipe()
        try process.run()
        defer { process.terminate() }
        let seen = try #require(InterpreterScript.shared.script(pid: process.processIdentifier, executable: "/bin/sh"))
        #expect(seen.name == "wait.sh")
        #expect(seen.sha256 != nil)
        try Data("read other\n".utf8).write(to: file)
        #expect(ScriptRef.file(at: file.path)?.sha256 != seen.sha256)
    }

    @Test func aScriptIsHashedInChunksToTheSameDigest() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-chunks-\(UUID().uuidString).py")
        defer { try? FileManager.default.removeItem(at: file) }
        let bytes = Data((0..<(InterpreterScript.hashChunkBytes * 3 + 1_234)).map { UInt8(truncatingIfNeeded: $0 &* 31) })
        try bytes.write(to: file)
        let expected = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        #expect(ScriptRef.file(at: file.path)?.sha256 == expected)
        try Data().write(to: file)
        #expect(ScriptRef.file(at: file.path)?.sha256 == SHA256.hash(data: Data()).map { String(format: "%02x", $0) }.joined())
    }

    @Test func aScriptThatCannotBeReadIsKnownByItsFileRecord() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-closed-\(UUID().uuidString).sh")
        try Data("one\n".utf8).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        func close() throws { try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: file.path) }
        try close()
        let made = try #require(ScriptRef.file(at: file.path))
        #expect(made.sha256 == nil)
        #expect(made.canBeAllowed)
        #expect(made.isUnchanged(try #require(ScriptRef.file(at: file.path))))
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        try Data("two\n".utf8).write(to: file)
        try close()
        #expect(!made.isUnchanged(try #require(ScriptRef.file(at: file.path))))
    }

    private func stamp(_ path: String) throws -> InterpreterScript.Stamp {
        var info = stat()
        try #require(stat(path, &info) == 0)
        return InterpreterScript.Stamp(path: path, device: info.st_dev, inode: UInt64(info.st_ino), size: Int64(info.st_size),
                                       changed: info.st_ctimespec.tv_sec, changedNanoseconds: info.st_ctimespec.tv_nsec)
    }

    @Test(.timeLimit(.minutes(1))) func aPipePutInPlaceOfTheScriptIsRefusedAtOnce() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-fifo-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let script = folder.appendingPathComponent("job.py").path
        try Data("print(1)\n".utf8).write(to: URL(fileURLWithPath: script))
        let record = try stamp(script)
        try FileManager.default.removeItem(atPath: script)
        try #require(mkfifo(script, 0o600) == 0)
        let started = Date()
        #expect(InterpreterScript.digest(of: script, matching: record) == .changed)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(ScriptRef.file(at: script) == nil)
    }

    @Test func aLinkPutInPlaceOfTheScriptIsRefused() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-link-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let script = folder.appendingPathComponent("job.py").path, other = folder.appendingPathComponent("other.py").path
        try Data("print(1)\n".utf8).write(to: URL(fileURLWithPath: script))
        try Data("print(1)\n".utf8).write(to: URL(fileURLWithPath: other))
        let record = try stamp(script)
        try FileManager.default.removeItem(atPath: script)
        try FileManager.default.createSymbolicLink(atPath: script, withDestinationPath: other)
        #expect(InterpreterScript.digest(of: script, matching: record) == .changed)
    }

    @Test func aScriptChangedWhileReadLeavesNothingToAllow() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-changed-\(UUID().uuidString).py").path
        defer { try? FileManager.default.removeItem(atPath: file) }
        try Data("print(1)\n".utf8).write(to: URL(fileURLWithPath: file))
        let record = try stamp(file)
        try Data("print(2)\n".utf8).write(to: URL(fileURLWithPath: file))
        #expect(InterpreterScript.digest(of: file, matching: record) == .changed)
        #expect(InterpreterScript.digest(of: file, matching: try stamp(file)) != .changed)
    }

    @Test func anAllowNeedsTheSameContentsAndADenyOnlyThePath() {
        let ref = AppRef(name: "python3", path: "/usr/bin/python3", identifyBy: .path)
        var app = AppIdentity(name: "python3", path: "/usr/bin/python3", signing: .adHoc)
        func request() -> ConnectionRequest {
            ConnectionRequest(app: app, endpoint: Endpoint(host: "example.com", ip: "203.0.113.4", port: 443, transport: .tcp))
        }
        var condition = RuleCondition(app: .app(ref))
        condition.script = ScriptRef(path: "/s/job.py", sha256: "aa")
        let engine = RuleEngine(.init())
        #expect(!engine.matches(condition, request(), action: .allow))
        app.script = ScriptRef(path: "/s/job.py", sha256: "aa")
        #expect(engine.matches(condition, request(), action: .allow))
        app.script = ScriptRef(path: "/s/job.py", sha256: "bb")
        #expect(!engine.matches(condition, request(), action: .allow))
        #expect(engine.matches(condition, request(), action: .deny))
        app.script = ScriptRef(path: "/s/other.py", sha256: "aa")
        #expect(!engine.matches(condition, request(), action: .deny))
    }

    @Test func everyPartOfAConditionSurvivesEncoding() throws {
        let ref = AppRef(name: "python3", path: "/usr/bin/python3", identifyBy: .path)
        var condition = RuleCondition(app: .app(ref), server: .domain("example.com"), port: .single(443), transport: .tcp,
                                      direction: .both, interface: .named("en0"), geo: .countries(["PL"]), via: ref)
        condition.owner = .user(501)
        condition.verifiedOnly = true
        condition.script = ScriptRef(path: "/s/job.py", sha256: "aa", stamp: "1.2.3.4")
        let read = try JSONDecoder().decode(RuleCondition.self, from: JSONEncoder().encode(condition))
        #expect(read == condition)
    }

    @Test func alertsFromDifferentScriptsOrStartersAreNotAnsweredTogether() {
        var app = AppIdentity(name: "python3", path: "/usr/bin/python3", signing: .adHoc)
        let endpoint = Endpoint(host: "example.com", ip: "203.0.113.4", port: 443, transport: .tcp)
        let plain = PendingAlert(app: app, endpoint: endpoint).dedupeKey
        app.script = ScriptRef(path: "/s/job.py", sha256: "aa")
        let scripted = PendingAlert(app: app, endpoint: endpoint).dedupeKey
        app.startedByPath = "/Applications/Terminal.app/Contents/MacOS/Terminal"
        let started = PendingAlert(app: app, endpoint: endpoint).dedupeKey
        #expect(Set([plain, scripted, started]).count == 3)
    }
}
