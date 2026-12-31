import Darwin
import Foundation
import Testing
import os
@testable import ENGFCore

@Suite("Env files with keys") struct EnvFileProtectionTests {
    private let node = CaptureProcess(path: "/opt/node", signingID: "node", teamID: "HX7739G8FX", isHardenedRuntime: true, isNameProven: true)
    private let editor = CaptureProcess(path: "/Applications/Editor.app/Contents/MacOS/Editor", signingID: "org.editor", teamID: "EDITOR", isHardenedRuntime: true, isNameProven: true)
    private let key = ProcessKey(pid: 50, seconds: 1, microseconds: 0)
    private static let secret = "ghp_" + "q7Zk2Lw9Tn4Rb8Vc3Hs6Jd1Mf5Gp0XyA4eB6"

    private func config(_ mode: CaptureAccessMode, _ rules: [CaptureAccessRule] = [], asks: Bool = false) -> CaptureAccessConfig {
        CaptureAccessConfig(ownTeamID: "ABCDE12345", ownBundleID: "io.example.engf.app", asksAfterSecretRead: asks, envFileMode: mode, envFileRules: rules)
    }

    private func info(size: Int64 = 10, number: UInt64 = 7) -> stat { var info = stat(); info.st_ino = number; info.st_size = size; return info }

    private func engine(_ config: CaptureAccessConfig) -> EnvFileEngine {
        let engine = EnvFileEngine(config: config)
        engine.set(homes: [EnvHome(path: "/Users/ann")])
        #expect(engine.note("/Users/ann/p/shop/.env", info(), kinds: 1 << 3, project: nil))
        #expect(engine.note("/Users/ann/p/other/.env", info(number: 8), kinds: 1, project: nil))
        return engine
    }

    private func read(_ engine: EnvFileEngine, _ path: String, by process: CaptureProcess, size: Int64 = 10, at now: Date = Date(),
                      use: EnvFileEngine.Use = .read) -> EnvFileEngine.Answer {
        engine.answer(use, reading: path, info(size: size), process: key, by: { process }, startedBy: { "/bin/zsh" }, at: now)
    }

    @Test func aToolIsAllowedInOneProjectAndAnUnknownFileIsNobodysBusiness() {
        let engine = engine(config(.enforce, [CaptureAccessRule(signingID: "node", teamID: "HX7739G8FX", allow: true, place: "/Users/ann/p/shop"),
                                              CaptureAccessRule(signingID: "org.editor", teamID: "EDITOR", allow: true)]))
        #expect(read(engine, "/Users/ann/p/shop/.env", by: node).isAllowed && !read(engine, "/Users/ann/p/other/.env", by: node).isAllowed)
        #expect(read(engine, "/Users/ann/p/other/.env", by: editor).isAllowed)
        #expect(read(engine, "/Users/ann/p/none/.env", by: CaptureProcess(path: "/tmp/x")) == .init(isAllowed: true))
        engine.update(config: config(.off))
        #expect(read(engine, "/Users/ann/p/other/.env", by: node).isAllowed)
    }

    @Test func onlyWhatAnEntryAllowsHangsOnAProof() {
        let engine = engine(config(.enforce, [CaptureAccessRule(signingID: "node", teamID: "HX7739G8FX", allow: true, place: "/Users/ann/p/shop")]))
        func hangs(_ process: CaptureProcess, _ path: String, _ use: EnvFileEngine.Use = .read) -> Bool {
            var process = process
            process.isNameProven = nil
            return engine.hangsOnProof(use, reading: path, info(), by: { process })
        }
        #expect(hangs(node, "/Users/ann/p/shop/.env") && !hangs(node, "/Users/ann/p/other/.env") && !hangs(editor, "/Users/ann/p/shop/.env"))
        #expect(!hangs(node, "/Users/ann/p/none/.env") && engine.drain().isEmpty)
        engine.update(config: config(.off))
        #expect(!hangs(node, "/Users/ann/p/shop/.env"))
    }

    @Test func theReportNamesTheKindTheProjectAndTheStarterAndNeverTheKey() {
        let engine = engine(config(.monitor, asks: true)), now = Date()
        #expect(read(engine, "/Users/ann/p/shop/.env", by: node, at: now).watched == "an .env file with keys (GitHub)")
        for seconds in [30.0, 90, 3500] { #expect(read(engine, "/Users/ann/p/shop/.env", by: node, at: now.addingTimeInterval(seconds)).isAllowed) }
        #expect(read(engine, "/Users/ann/p/other/.env", by: node, at: now).isAllowed)
        let events = engine.drain()
        #expect(events.map(\.place) == ["/Users/ann/p/shop", "/Users/ann/p/other"] && events.allSatisfy { !$0.denied && $0.startedBy == "/bin/zsh" })
        let finding = SystemNoticeFindings.finding(for: events[0], program: "node")
        #expect(finding.message == "node read an .env file with keys (GitHub) (/Users/ann/p/shop/.env). Project: /Users/ann/p/shop. It was started by zsh.")
        #expect(finding.id != SystemNoticeFindings.finding(for: events[1], program: "node").id)
        #expect(EndpointIPC.batches(EndpointReports(secretReads: events)).compactMap(EndpointIPC.decodeReports).flatMap(\.secretReads) == events)
    }

    @Test func aChangedFileCountsAsBeforeUntilItWasReadAgain() {
        let engine = engine(config(.enforce))
        #expect(read(engine, "/Users/ann/p/shop/.env", by: node, size: 11) == .init(isAllowed: false, isStale: true))
        #expect(!engine.note("/Users/ann/p/shop/.env", info(size: 11), kinds: 1, project: nil))
        #expect(!read(engine, "/Users/ann/p/shop/.env", by: node, size: 11).isStale)
        #expect(engine.note("/Users/ann/p/shop/.env", info(size: 12), kinds: 0, project: nil) && read(engine, "/Users/ann/p/shop/.env", by: node).isAllowed)
    }

    @Test func whichProgramsAreTools() {
        #expect(node.isTool && !editor.isTool)
        #expect(CaptureProcess(path: "/bin/cat", signingID: "com.apple.cat", isPlatformBinary: true).isTool)
        #expect(CaptureProcess(path: "/opt/homebrew/bin/rg", signingID: "rg").isTool)
        #expect(CaptureProcess(path: "/tmp/eslint-server", signingID: "node", teamID: "HX7739G8FX", isHardenedRuntime: true, isNameProven: true).isTool)
    }

    @Test func thePolicyTravelsAndLettingMoreThroughNeedsAnAdministrator() throws {
        let rule = CaptureAccessRule(path: "/opt/x", allow: true, place: "/Users/ann/p/shop")
        let saved = config(.enforce, [rule])
        #expect(CaptureAccessConfig(data: try JSONEncoder().encode(saved)) == saved && !saved.isOff)
        #expect(saved.weakens(comparedTo: config(.enforce)) && config(.monitor).weakens(comparedTo: config(.enforce)) && !config(.enforce).weakens(comparedTo: saved))
        var elsewhere = rule; elsewhere.place = "/Users/ann/p/other"
        #expect(config(.enforce, [elsewhere]).weakens(comparedTo: saved) && !config(.enforce, [elsewhere]).appliesTheSamePolicy(as: saved))
        #expect(saved.applies(rule, asListedIn: [rule], of: \.envFileRules) && !saved.applies(elsewhere, asListedIn: [elsewhere], of: \.envFileRules))
        #expect(!rule.matches(CaptureProcess(path: "/opt/x")))
        let older = try #require(CaptureAccessConfig(data: Data(#"{"mode":"off","rules":[{"id":"00000000-0000-0000-0000-000000000001","path":"/x","allow":true}],"ownBundleID":"a"}"#.utf8)))
        #expect(older.envFileMode == .off && older.envFileRules.isEmpty && older.rules[0].place == nil)
    }


    @Test func enforceRefusesToMoveOrCopyAFolderWithAFileTheProgramMayNotRead() {
        let engine = engine(config(.enforce, [CaptureAccessRule(signingID: "node", teamID: "HX7739G8FX", allow: true, place: "/Users/ann/p/shop"),
                                              CaptureAccessRule(signingID: "org.editor", teamID: "EDITOR", allow: true)]))
        #expect(engine.folders() == ["/Users/ann/p", "/Users/ann/p/other", "/Users/ann/p/shop"])
        for use in [EnvFileEngine.Use.copy, .move(to: "/Users/ann/p/.x")] {
            #expect(!read(engine, "/Users/ann/p/other", by: node, use: use).isAllowed && !read(engine, "/Users/ann/p", by: node, use: use).isAllowed)
        }
        #expect(engine.paths(in: "/Users/ann/p/.x").isEmpty)
        let events = engine.drain()
        #expect(events.map(\.path) == ["/Users/ann/p/other"] && events[0].place == "/Users/ann/p/other", "told once a minute for each project")
        #expect(SystemNoticeFindings.finding(for: events[0], program: "node").message
                == "node tried to copy, move or replace a folder with an .env file with keys (Anthropic) (/Users/ann/p/other). eNGF denied it. It was started by zsh.")
        #expect(read(engine, "/Users/ann/p/other", by: node).isAllowed)
        #expect(read(engine, "/Users/ann/p/other", by: editor, use: .move(to: "/Users/ann/Library/x")).isFollowed)
        #expect(!read(engine, "/Users/ann/Library/x/.env", by: node).isAllowed)
        #expect(!read(engine, "/Users/ann/Library/x", by: node, use: .move(to: "/Users/ann/p/shop")).isAllowed)
    }

    @Test func monitorLetsAFolderMoveWithoutAWordAndFollowsIt() {
        let engine = engine(config(.monitor))
        let answer = read(engine, "/Users/ann/p/shop", by: node, use: .move(to: "/Users/ann/p/.x"))
        #expect(answer.isAllowed && answer.isFollowed && engine.drain().isEmpty)
        #expect(engine.paths(in: "/Users/ann/p/.x") == ["/Users/ann/p/.x/.env"] && engine.folders().contains("/Users/ann/p/.x"))
        #expect(read(engine, "/Users/ann/p/.x/.env", by: node).isAllowed)
        #expect(engine.drain().map(\.place) == ["/Users/ann/p/.x"])
        #expect(read(engine, "/Users/ann/p/other", by: node, use: .copy).isAllowed)
        #expect(read(engine, "/Users/ann/p/.x", by: node, use: .move(to: nil)) == .init(isAllowed: true))
        let taken = engine.drain()
        #expect(taken.map(\.isTaken) == [true] && taken.map(\.path) == ["/Users/ann/p/other"])
        #expect(read(engine, "/Users/ann/none", by: node, use: .move(to: "/x")) == .init(isAllowed: true))
    }

    @Test func whatAMoveReplacesIsTakenButNotRead() {
        let engine = engine(config(.monitor, asks: true)), path = "/Users/ann/p/shop/.env"
        let answer = read(engine, path, by: node, use: .replace(by: "/Users/ann/p/shop/new"))
        #expect(answer == .init(isAllowed: true) && engine.drain().map(\.isTaken) == [true])
        #expect(read(engine, path, by: node).watched != nil)
        engine.update(config: config(.enforce))
        #expect(!read(engine, path, by: node, use: .replace(by: nil)).isAllowed)
        engine.update(config: config(.monitor))
        #expect(read(engine, "/Users/ann/p/shop", by: node, use: .replace(by: "/Users/ann/p/.x")).isFollowed)
        #expect(engine.paths(in: "/Users/ann/p/.x") == ["/Users/ann/p/.x/.env"] && engine.folders(in: "/Users/ann/p/.x") == ["/Users/ann/p", "/Users/ann/p/.x"])
    }

    @Test func aFolderWithManyProjectsIsOneFindingAndOneAllow() throws {
        let engine = engine(config(.enforce)), mv = CaptureProcess(path: "/bin/mv", signingID: "com.apple.mv", isPlatformBinary: true)
        #expect(!read(engine, "/Users/ann/p", by: mv, use: .move(to: "/Users/ann/q")).isAllowed)
        let event = try #require(engine.drain().first)
        #expect(event.place == "/Users/ann/p" && event.path == "/Users/ann/p")
        #expect(SystemNoticeFindings.finding(for: event, program: "mv").message
                == "mv tried to copy, move or replace a folder with 2 projects that keep keys in .env files (Anthropic, GitHub) (/Users/ann/p). eNGF denied it. It was started by zsh.")
        engine.update(config: config(.enforce, [CaptureAccessRule(signingID: "com.apple.mv", allow: true, place: "/Users/ann/p")]))
        #expect(!read(engine, "/Users/ann/p/shop", by: mv, use: .copy).isAllowed && !read(engine, "/Users/ann/p/shop/.env", by: mv).isAllowed)
        _ = engine.drain()
        #expect(!read(engine, "/Users/ann/p", by: mv, use: .copy).isAllowed && !read(engine, "/Users/ann/p", by: mv, use: .move(to: nil)).isAllowed)
        #expect(!read(engine, "/Users/ann/p", by: mv, use: .move(to: "/" + String(repeating: "a", count: 1024))).isAllowed)
        #expect(engine.drain().map(\.place) == ["/Users/ann/p/other"])
        #expect(read(engine, "/Users/ann/p", by: mv, use: .move(to: "/Users/ann/q")).isFollowed)
    }

    @Test func aCopyOfAWholeHomeIsJudged() {
        let engine = engine(config(.enforce))
        #expect(engine.homesWithFiles == ["/Users/ann"] && !read(engine, "/Users/ann", by: node, use: .copy).isAllowed)
        engine.update(config: config(.enforce, [CaptureAccessRule(signingID: "node", teamID: "HX7739G8FX", allow: true, place: "/Users/ann")]))
        #expect(!read(engine, "/Users/ann", by: node, use: .copy).isAllowed)
        #expect(engine.forget("/Users/ann/p/shop/.env") && engine.forget("/Users/ann/p/other/.env") && engine.homesWithFiles.isEmpty)
    }

    @Test func anExtensionOrAppOfAnotherVersionUnderstandsTheStatus() throws {
        let new = EndpointCapabilities(envFiles: .running, missesEnvFiles: true)
        #expect(try JSONDecoder().decode(EndpointCapabilities.self, from: JSONEncoder().encode(new)) == new)
        #expect(try JSONDecoder().decode(EndpointCapabilities.self, from: Data(#"{"envFiles":"running"}"#.utf8)).missesEnvFiles == nil)
        #expect(new.overall == .running)
        let long = CaptureAccessRule(path: "/x", allow: true, place: "/" + String(repeating: "a", count: 1024))
        #expect(CaptureAccessConfig(data: try JSONEncoder().encode(config(.monitor, [long]))) == nil)
    }


    private final class Home {
        let path: String
        init() throws {
            let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-env-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let real = try #require(realpath(folder.path, nil))
            path = String(cString: real)
            free(real)
        }
        deinit { try? FileManager.default.removeItem(atPath: path) }
        func write(_ name: String, _ text: String, atomically: Bool = false) throws {
            let url = URL(fileURLWithPath: path + "/" + name)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try text.write(to: url, atomically: atomically, encoding: .utf8)
        }
    }

    private func until(_ isDone: () -> Bool) async throws -> Bool {
        for _ in 0..<150 {
            if isDone() { return true }
            try await Task.sleep(for: .milliseconds(100))
        }
        return isDone()
    }

    @Test func aSearchFindsTheFilesWithAKeyAndTheirProject() throws {
        let home = try Home(), engine = EnvFileEngine(config: config(.monitor)), line = "TOKEN=\(Self.secret)\n"
        try home.write("shop/apps/api/.env", line)
        try home.write("shop/.git", "gitdir: elsewhere")
        try home.write("plain/.env", "DEBUG=1\nTOKEN=changeme\n")
        try home.write("plain/.env.example", line)
        try home.write("Library/x/.env", line)
        try home.write("shop/node_modules/m/.env", line)
        try FileManager.default.createSymbolicLink(atPath: home.path + "/link", withDestinationPath: home.path + "/shop/apps")
        try FileManager.default.createSymbolicLink(atPath: home.path + "/.env", withDestinationPath: home.path + "/shop/apps/api/.env")
        let keeper = EnvFileKeeper(engine: engine) {}
        keeper.start(homes: [home.path])
        keeper.settle()
        #expect(engine.paths() == [home.path + "/shop/apps/api/.env"])
        var info = stat()
        #expect(lstat(home.path + "/shop/apps/api/.env", &info) == 0)
        let answer = engine.answer(reading: home.path + "/shop/apps/api/.env", info, process: key, by: { node })
        #expect(answer.isAllowed && !answer.isStale && engine.drain().map(\.place) == [home.path + "/shop"])
        keeper.stop()
        keeper.settle()
        #expect(engine.paths().isEmpty)
    }

    @Test(.timeLimit(.minutes(2))) func whatChangesAfterTheSearchIsNoticed() async throws {
        let home = try Home(), engine = EnvFileEngine(config: config(.monitor)), line = "TOKEN=\(Self.secret)\n"
        try home.write("a/readme", "x")
        let keeper = EnvFileKeeper(engine: engine) {}
        keeper.start(homes: [home.path])
        keeper.settle()
        #expect(engine.paths().isEmpty)
        try home.write("a/.env", line)
        #expect(try await until { engine.paths() == [home.path + "/a/.env"] })
        try home.write("a/.env", "TOKEN=\n", atomically: true)
        #expect(try await until { engine.paths().isEmpty })
        try home.write("a/.env", line, atomically: true)
        #expect(try await until { engine.paths() == [home.path + "/a/.env"] })
        try FileManager.default.moveItem(atPath: home.path + "/a", toPath: home.path + "/b")
        #expect(try await until { engine.paths() == [home.path + "/b/.env"] })
        try FileManager.default.removeItem(atPath: home.path + "/b")
        #expect(try await until { engine.paths().isEmpty })
        keeper.stop()
        keeper.settle()
    }

    @Test func filesOfHomesThatStayAreKeptAndAStopWaitsForNothing() throws {
        let first = try Home(), second = try Home(), engine = EnvFileEngine(config: config(.monitor))
        for home in [first, second] { try home.write("a/.env", "TOKEN=\(Self.secret)\n") }
        let keeper = EnvFileKeeper(engine: engine) {}
        keeper.start(homes: [first.path, second.path])
        keeper.settle()
        #expect(Set(engine.paths()) == [first.path + "/a/.env", second.path + "/a/.env"])
        engine.set(homes: EnvFileDisk.local([first.path], volumes: EnvFileDisk.volumes()))
        #expect(engine.paths() == [first.path + "/a/.env"])
        keeper.stop()
        #expect(engine.paths().isEmpty, "at once")
        keeper.start(homes: [first.path])
        keeper.settle()
        #expect(engine.paths() == [first.path + "/a/.env"])
        keeper.stop()
    }

    @Test(.timeLimit(.minutes(5))) func aWorkerThatHangsHoldsUpNeitherStopNorStart() async throws {
        let home = try Home(), engine = EnvFileEngine(config: config(.monitor)), hang = DispatchSemaphore(value: 0), hangs = DispatchSemaphore(value: 0)
        try home.write("a/.env", "TOKEN=\(Self.secret)\n")
        let isFirst = OSAllocatedUnfairLock(initialState: true)
        let keeper = EnvFileKeeper(engine: engine, onSearch: { _ in
            if isFirst.withLock({ first in defer { first = false }; return first }) { hangs.signal(); hang.wait() }
        }, onChange: {})
        keeper.start(homes: [home.path])
        await withCheckedContinuation { done in DispatchQueue.global().async { hangs.wait(); done.resume() } }
        keeper.stop()
        #expect(engine.paths().isEmpty)
        keeper.start(homes: [home.path])
        keeper.settle()
        #expect(engine.paths() == [home.path + "/a/.env"])
        hang.signal()
        keeper.stop()
    }

    @Test func aFileIsKnownByTheNameTheVolumeKeeps() throws {
        let home = try Home(), engine = EnvFileEngine(config: config(.monitor)), line = "TOKEN=\(Self.secret)\n"
        let composed = "caf\u{E9}", decomposed = "cafe\u{301}"
        try home.write("Shop/.env", line)
        #expect(mkdir(home.path + "/" + composed, 0o755) == 0)
        let file = open(home.path + "/" + composed + "/.ENV", O_WRONLY | O_CREAT, 0o644)
        #expect(line.withCString { write(file, $0, strlen($0)) } > 0 && close(file) == 0)
        guard access(home.path + "/shop/.env", F_OK) == 0 else { return }
        let keeper = EnvFileKeeper(engine: engine) {}
        keeper.start(homes: [home.path])
        keeper.settle()
        func bytes() -> Set<[UInt8]> { Set(engine.paths().map { Array($0.utf8) }) }
        func names(_ names: String...) -> Set<[UInt8]> { Set(names.map { Array((home.path + "/" + $0).utf8) }) }
        #expect(bytes() == names("Shop/.env", composed + "/.ENV"))
        #expect(rename(home.path + "/Shop", home.path + "/shop") == 0 && rename(home.path + "/" + composed, home.path + "/" + decomposed) == 0)
        for path in engine.paths() { keeper.recheck(path) }
        keeper.settle()
        #expect(bytes() == names("shop/.env", decomposed + "/.ENV"))
        keeper.stop()
    }

    @Test func linksInAPathAndForeignPlacesAreNotFollowed() throws {
        let home = try Home(), other = try Home(), engine = EnvFileEngine(config: config(.monitor)), line = "TOKEN=\(Self.secret)\n"
        try home.write("a/b/.env", line)
        try other.write("b/.env", line)
        try other.write("b/.git/HEAD", "x")
        let keeper = EnvFileKeeper(engine: engine) {}
        keeper.start(homes: [home.path])
        keeper.settle()
        #expect(engine.paths().count == 1)
        try FileManager.default.removeItem(atPath: home.path + "/a")
        try FileManager.default.createSymbolicLink(atPath: home.path + "/a", withDestinationPath: other.path)
        #expect(!EnvFileDisk.holdsRepository(home.path + "/a/b") && EnvFileDisk.holdsRepository(other.path + "/b"))
        keeper.recheck(home.path + "/a/b/.env")
        keeper.settle()
        #expect(engine.paths().isEmpty)
        #expect(engine.isElsewhere(home.path + "/a/b/.env", mounts: ["/", home.path + "/a"]) && !engine.isElsewhere(home.path + "/a/b/.env", mounts: ["/"]))
        keeper.stop()
    }

    @Test func whatIsMountedInAHomeIsNotTouched() throws {
        let home = try Home(), engine = EnvFileEngine(config: config(.monitor)), line = "TOKEN=\(Self.secret)\n", root = home.path
        for folder in ["a", "b"] { try home.write(folder + "/.env", line) }
        let keeper = EnvFileKeeper(engine: engine, volumes: { [("/", true), (root + "/a", true)] })
        keeper.start(homes: [root])
        keeper.settle()
        keeper.recheck(root + "/a/.env")
        keeper.settle()
        #expect(engine.paths() == [root + "/b/.env"])
        keeper.stop()
        let remote = EnvFileKeeper(engine: engine, volumes: { [("/", true), (root, false)] })
        remote.start(homes: [root])
        remote.settle()
        #expect(engine.paths().isEmpty)
        remote.stop()
    }

    @Test func aWorkerThatWasStoppedChangesNothingMore() async throws {
        let home = try Home(), engine = EnvFileEngine(config: config(.monitor)), path = home.path, hang = DispatchSemaphore(value: 0), hangs = DispatchSemaphore(value: 0)
        try home.write("a/.env", "TOKEN=\(Self.secret)\n")
        let worker = EnvFileWorker(engine: engine, volumes: { hangs.signal(); hang.wait(); return EnvFileDisk.volumes() }, onSearch: { _ in Issue.record("searched") },
                                   onChange: { Issue.record("changed") })
        worker.start([path])
        await withCheckedContinuation { done in DispatchQueue.global().async { hangs.wait(); done.resume() } }
        worker.cancel()
        engine.set(homes: [EnvHome(path: "/Users/ann")])
        #expect(engine.note("/Users/ann/p/.env", info(), kinds: 1, project: nil))
        hang.signal()
        worker.settle()
        #expect(engine.paths() == ["/Users/ann/p/.env"])
    }

    @Test func manyFoldersAtOnceDoNotPutOffTheFiles() throws {
        let home = try Home(), engine = EnvFileEngine(config: config(.monitor)), root = home.path
        let worker = EnvFileWorker(engine: engine, volumes: EnvFileDisk.volumes, onSearch: { _ in }, onChange: {})
        worker.start([root])
        worker.settle()
        try home.write("a/.env", "TOKEN=\(Self.secret)\n")
        worker.add(files: [root + "/a/.env"], folders: (0..<100).map { root + "/f\($0)" })
        worker.settle()
        #expect(engine.paths() == [root + "/a/.env"])
        worker.cancel()
    }

    @Test func aFileThatWaitedIsReadOnceThereIsRoom() throws {
        let home = try Home(), engine = EnvFileEngine(config: config(.monitor))
        for number in 0..<20 { try home.write("heap/.env.\(number)", "TOKEN=\(Self.secret)\n") }
        let keeper = EnvFileKeeper(engine: engine) {}
        keeper.start(homes: [home.path])
        keeper.settle()
        #expect(engine.paths().count == 16 && engine.missesFiles)
        for path in engine.paths().prefix(4) { try FileManager.default.removeItem(atPath: path); keeper.recheck(path) }
        keeper.settle()
        #expect(engine.paths().count == 16 && !engine.missesFiles)
        keeper.stop()
    }

    @Test func macOSAgreesToFetchAndMountNothing() {
        #expect(EnvFileDisk.withoutFetching { getiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, IOPOL_SCOPE_THREAD) } == IOPOL_MATERIALIZE_DATALESS_FILES_OFF)
        #expect(EnvFileKeeper.setMountsOnAccess(false) && getiopolicy_np(IOPOL_TYPE_VFS_TRIGGER_RESOLVE, IOPOL_SCOPE_PROCESS) == IOPOL_VFS_TRIGGER_RESOLVE_OFF)
        #expect(EnvFileKeeper.setMountsOnAccess(true))
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1")) func measuresThisMac() throws {
        let engine = EnvFileEngine(config: config(.monitor)), home = NSHomeDirectory()
        for round in 1...2 {
            var before = rusage(), after = rusage()
            getrusage(RUSAGE_SELF, &before)
            let keeper = EnvFileKeeper(engine: engine, onSearch: { print("ENV search \(round): \($0)") }, onChange: {})
            keeper.start(homes: [home])
            keeper.settle()
            getrusage(RUSAGE_SELF, &after)
            let used = { (usage: rusage) in Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) + Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6 }
            print("ENV cpu \(used(after) - used(before)) s, files with a key \(engine.paths().count)")
        }
        let path = home + "/projects/made up/.env", times = 100_000
        engine.set(homes: [EnvHome(path: home)])
        #expect(engine.note(path, info(), kinds: 1, project: nil))
        func time(_ name: String, _ path: String, _ process: CaptureProcess) {
            let clock = ContinuousClock.now
            for _ in 0..<times { _ = engine.answer(reading: path, info(), process: key, by: { process }) }
            print("ENV \(name): \((ContinuousClock.now - clock) / times)")
        }
        time("answer, no such file", home + "/none", node)
        time("answer, a file with a key", path, node)
        engine.update(config: config(.monitor, (0..<500).map { CaptureAccessRule(path: "/opt/\($0)", allow: true, place: home + "/x\($0)") }))
        time("the same with 500 rules", path, node)

        let busy = try Home(), keeper = EnvFileKeeper(engine: engine) {}
        keeper.start(homes: [busy.path])
        keeper.settle()
        var before = rusage(), written = rusage(), after = rusage()
        getrusage(RUSAGE_SELF, &before)
        for number in 0..<20_000 { try busy.write("p\(number % 200)/f\(number)", "x") }
        getrusage(RUSAGE_SELF, &written)
        Thread.sleep(forTimeInterval: 4)
        keeper.settle()
        getrusage(RUSAGE_SELF, &after)
        let used = { (usage: rusage) in Double(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) + Double(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6 }
        print("ENV 20000 files written: cpu \(used(written) - used(before)) s with the writing, \(used(after) - used(written)) s after it")
        keeper.stop()
        keeper.settle()
    }
}
