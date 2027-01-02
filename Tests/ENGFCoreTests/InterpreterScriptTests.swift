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

    private func running(_ script: String, in folder: URL) throws -> Process {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [script]
        process.currentDirectoryURL = folder
        process.standardInput = Pipe()
        try process.run()
        return process
    }

    private func folder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-script-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    @Test func aScriptPutInPlaceAfterTheStartIsNotAllowed() throws {
        let folder = try folder(), file = folder.appendingPathComponent("wait.sh")
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("read line\n".utf8).write(to: file)
        let process = try running("wait.sh", in: folder), pid = process.processIdentifier
        defer { process.terminate() }
        try Data("read other\n".utf8).write(to: file)
        let late = try #require(InterpreterScript().script(pid: pid, version: 1, executable: "/bin/sh") { true })
        #expect(late.name == "wait.sh" && !late.canBeAllowed)
    }

    @Test func aLinkTurnedAfterTheStartIsNotAllowed() throws {
        let folder = try folder(), link = folder.appendingPathComponent("link.sh")
        defer { try? FileManager.default.removeItem(at: folder) }
        for name in ["a.sh", "b.sh"] { try Data("read line # \(name)\n".utf8).write(to: folder.appendingPathComponent(name)) }
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: "a.sh")
        let process = try running("link.sh", in: folder)
        defer { process.terminate() }
        try FileManager.default.removeItem(at: link)
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: "b.sh")
        let found = try #require(InterpreterScript().script(pid: process.processIdentifier, version: 1, executable: "/bin/sh") { true })
        #expect(!found.canBeAllowed)
    }

    @Test func aScriptIsLookedForWhereItsProcessStarted() throws {
        let folder = try folder(), other = folder.appendingPathComponent("other")
        defer { try? FileManager.default.removeItem(at: folder) }
        try FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
        try Data("read line # allowed\n".utf8).write(to: other.appendingPathComponent("wait.sh"))
        try Data("cd other; echo; read line\n".utf8).write(to: folder.appendingPathComponent("wait.sh"))
        let process = Process(), output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["wait.sh"]
        process.currentDirectoryURL = folder
        (process.standardInput, process.standardOutput) = (Pipe(), output)
        let before = Date().addingTimeInterval(-1)
        try process.run()
        defer { process.terminate() }
        _ = output.fileHandleForReading.readData(ofLength: 1)
        let pid = process.processIdentifier
        func script(_ scripts: InterpreterScript) throws -> ScriptRef { try #require(scripts.script(pid: pid, version: 1, executable: "/bin/sh") { true }) }

        #expect(try script(InterpreterScript()).path.hasSuffix("/other/wait.sh"))

        let told = InterpreterScript()
        told.apply(ProcessNews(follows: true, folders: [.init(pid: pid, version: 1, path: folder.path)]), at: before)
        let found = try script(told)
        #expect(!found.path.hasSuffix("/other/wait.sh") && found.canBeAllowed)

        let busy = InterpreterScript(patience: 0.05)
        busy.apply(ProcessNews(follows: true, folders: [.init(pid: pid, version: 1, path: folder.path)]), at: before)
        for version in 0..<Int32(5) {
            busy.apply(ProcessNews(folders: (1...1_000).map { .init(pid: getpid(), version: version * 1_000 + $0, path: "/") }), at: Date())
        }
        #expect(try !script(busy).path.hasSuffix("/other/wait.sh") && script(busy).canBeAllowed)

        let silent = InterpreterScript(patience: 0.05)
        silent.apply(ProcessNews(follows: true), at: before)
        #expect(try !script(silent).canBeAllowed)
        silent.linkEnded()
        #expect(try script(silent).canBeAllowed)
        let late = InterpreterScript()
        late.apply(ProcessNews(follows: true), at: Date().addingTimeInterval(5))
        #expect(try script(late).canBeAllowed)
    }

    @Test func newsThatIsLateIsWaitedForOnce() throws {
        let folder = try folder()
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("read line\n".utf8).write(to: folder.appendingPathComponent("wait.sh"))
        let before = Date().addingTimeInterval(-1)
        let process = try running("wait.sh", in: folder), pid = process.processIdentifier
        defer { process.terminate() }
        func script(_ scripts: InterpreterScript) throws -> ScriptRef { try #require(scripts.script(pid: pid, version: 1, executable: "/bin/sh") { true }) }
        let late = InterpreterScript(patience: 20)
        late.apply(ProcessNews(follows: true), at: before)
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.2) { late.apply(ProcessNews(folders: [.init(pid: pid, version: 1, path: folder.path)])) }
        #expect(try script(late).canBeAllowed)

        let silent = InterpreterScript(patience: 0.3)
        silent.apply(ProcessNews(follows: true), at: before)
        #expect(try !script(silent).canBeAllowed)
        let again = Date()
        for _ in 0..<50 { #expect(try !script(silent).canBeAllowed) }
        #expect(Date().timeIntervalSince(again) < 5, "not once for each connection")
    }

    @Test func aCopyOfAProcessHasItsScriptAndItsStart() throws {
        let folder = try folder(), file = folder.appendingPathComponent("wait.sh")
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("(read line) ; true\n".utf8).write(to: file)
        let began = Date(), process = try running("wait.sh", in: folder), pid = process.processIdentifier
        defer { process.terminate() }
        let start = ProcessNews.StartFolder(pid: pid, version: 1, path: folder.path, seconds: Int64(began.timeIntervalSince1970) + 1, microseconds: 0)
        func child(_ scripts: InterpreterScript) throws -> ScriptRef {
            scripts.apply(ProcessNews(forks: [.init(pid: pid, version: 2, parent: pid, parentVersion: 1)]))
            return try #require(scripts.script(pid: pid, version: 2, executable: "/bin/sh") { true })
        }
        let seen = InterpreterScript()
        seen.apply(ProcessNews(follows: true, folders: [start]), at: began.addingTimeInterval(-1))
        let script = try #require(seen.script(pid: pid, version: 1, executable: "/bin/sh") { true })
        let unseen = InterpreterScript()
        unseen.apply(ProcessNews(follows: true, folders: [start]), at: began.addingTimeInterval(-1))
        #expect(script.canBeAllowed)
        Thread.sleep(forTimeInterval: 2.1)
        try Data("another\n".utf8).write(to: file)
        #expect(try child(seen) == script, "it runs what its parent loaded")
        #expect(try !child(unseen).canBeAllowed)
    }

    @Test func aCopyIsAsOldAsWhatItIsACopyOf() throws {
        let folder = try folder(), file = folder.appendingPathComponent("fork.sh")
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("read go; (read line; true) ; true\n".utf8).write(to: file)
        let process = Process(), input = Pipe()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = [file.path]
        process.standardInput = input
        try process.run()
        defer { process.terminate() }
        Thread.sleep(forTimeInterval: 0.2)
        try Data("read go; (read line; true) ; true\n".utf8).write(to: file)
        Thread.sleep(forTimeInterval: 0.05)
        try input.fileHandleForWriting.write(contentsOf: Data("go\n".utf8))
        var child: Int32?
        for _ in 0..<100 where child == nil {
            Thread.sleep(forTimeInterval: 0.02)
            child = RunningProcess.all(claims: false).first { ProcessKey.read(pid: $0.pid)?.parent == process.processIdentifier }?.pid
        }
        let copy = try #require(child)
        let found = try #require(InterpreterScript().script(pid: copy, version: 1, executable: "/bin/sh") { true })
        #expect(found.name == "fork.sh" && !found.canBeAllowed)
    }

    @Test func aRunBeginsWithItsProgram() throws {
        let folder = try folder(), file = folder.appendingPathComponent("wait.sh")
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("read line\n".utf8).write(to: file)
        let began = Date(), process = try running("wait.sh", in: folder), pid = process.processIdentifier
        defer { process.terminate() }
        Thread.sleep(forTimeInterval: 0.05)
        try Data("read line\n".utf8).write(to: file)
        let scripts = InterpreterScript()
        scripts.apply(ProcessNews(follows: true, folders: [.init(pid: pid, version: 1, path: folder.path, seconds: Int64(Date().timeIntervalSince1970) + 1, microseconds: 0)]),
                      at: began.addingTimeInterval(-1))
        let found = try #require(scripts.script(pid: pid, version: 1, executable: "/bin/sh") { true })
        #expect(found.canBeAllowed)
    }

    @Test func startFoldersTravelWithTheNews() throws {
        let news = ProcessNews(folders: [.init(pid: 7, version: 9, path: "/tmp")])
        #expect(!news.isEmpty)
        let batches = EndpointIPC.batches(news)
        #expect(try batches.map { try #require(EndpointIPC.decodeProcesses($0)) } == [news])
        let forks = ProcessNews(forks: [.init(pid: 8, version: 3, parent: 7, parentVersion: 9)])
        #expect(!forks.isEmpty)
        #expect(EndpointIPC.batches(forks).compactMap(EndpointIPC.decodeProcesses) == [forks])
        #expect(!ProcessNews(folders: [.init(pid: 7, version: 9, path: "tmp")]).isPlausible)
        let old = try JSONDecoder().decode(ProcessNews.self, from: Data(#"{"origins":[],"ended":[],"suspects":[]}"#.utf8))
        #expect(old.isEmpty)
    }

    @Test func aRunKeepsTheScriptItWasFirstSeenWith() throws {
        let folder = try folder(), file = folder.appendingPathComponent("wait.sh")
        defer { try? FileManager.default.removeItem(at: folder) }
        try Data("read line\n".utf8).write(to: file)
        let process = try running("wait.sh", in: folder), pid = process.processIdentifier
        defer { process.terminate() }
        let scripts = InterpreterScript()
        let stale = try #require(scripts.script(pid: pid, version: 1, executable: "/bin/sh") { false })
        #expect(!stale.canBeAllowed, "the process runs something else by now")
        let seen = try #require(scripts.script(pid: pid, version: 1, executable: "/bin/sh") { true })
        #expect(seen.sha256 != nil)
        try Data("read other\n".utf8).write(to: file)
        #expect(scripts.script(pid: pid, version: 1, executable: "/bin/sh") { true } == seen)
        #expect(scripts.script(pid: pid, version: 2, executable: "/bin/sh") { true }?.canBeAllowed == false)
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

    @Test(.timeLimit(.minutes(5))) func aPipePutInPlaceOfTheScriptIsRefusedAtOnce() throws {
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
        func applies(_ action: RuleAction) -> Bool {
            !Fx.engine([Rule(action: action, condition: condition, groupID: Fx.group.id)]).applicableRules(for: request(), now: Fx.t0).isEmpty
        }
        #expect(!applies(.allow))
        app.script = ScriptRef(path: "/s/job.py", sha256: "aa")
        #expect(applies(.allow))
        app.script = ScriptRef(path: "/s/job.py", sha256: "bb")
        #expect(!applies(.allow))
        #expect(applies(.deny))
        app.script = ScriptRef(path: "/s/other.py", sha256: "aa")
        #expect(!applies(.deny))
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
