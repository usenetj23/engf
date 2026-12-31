import Darwin
import Foundation
import Synchronization
import Testing
@testable import ENGFCore

@Suite("Files encrypted quickly") struct EncryptionWatchTests {
    private final class Fake: Sendable {
        let sent = Mutex<[Int32]>([])
        let stopped = Mutex<Set<ProcessExecution>>([])
        let saved = Mutex<[EncryptionEvent]>([])
        let canSave = Mutex(true)
        var processes: EncryptionEngine.Processes {
            EncryptionEngine.Processes(signal: { [self] execution, signal in
                sent.withLock { $0.append(signal) }
                stopped.withLock { if signal == SIGSTOP { $0.insert(execution) } else { $0.remove(execution) } }
                return 0
            }, state: { [self] execution in stopped.withLock { $0.contains(execution) } ? .stopped : .running })
        }
        let looks = Mutex<[@Sendable () -> Void]>([])
        func look() { for look in looks.withLock({ looks in defer { looks = [] }; return looks }) { look() } }
        var signals: [Int32] { sent.withLock { $0 } }
    }

    private final class Fixture: Sendable {
        let home: URL
        let fake = Fake()
        let engine: EncryptionEngine
        let start = Date()

        init(mode: CaptureAccessMode = .enforce, rules: [CaptureAccessRule] = [], user: uid_t? = 501) throws {
            let base = try #require(FileManager.default.temporaryDirectory.path.withCString { realpath($0, nil) })
            defer { free(base) }
            home = URL(fileURLWithPath: String(cString: base)).appendingPathComponent("engf-encryption-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: home.appendingPathComponent("Documents"), withIntermediateDirectories: true)
            engine = EncryptionEngine(config: Self.config(mode, rules), places: EncryptionPlaces(homes: [home.path]), processes: fake.processes,
                                      save: { [fake] events in fake.saved.withLock { $0 = events }; return fake.canSave.withLock { $0 } },
                                      later: { [fake] queue, look in fake.looks.withLock { $0.append { queue.sync(execute: look) } } })
            if let user { engine.setUser(user) }
        }
        deinit { try? FileManager.default.removeItem(at: home) }

        static func config(_ mode: CaptureAccessMode, _ rules: [CaptureAccessRule] = []) -> CaptureAccessConfig {
            CaptureAccessConfig(ownBundleID: "app.engf", encryptionMode: mode, encryptionRules: rules)
        }

        func write(_ name: String, _ data: Data, in folder: String = "Documents") throws -> WatchedFile {
            let url = home.appendingPathComponent(folder).appendingPathComponent(name)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url)
            var info = stat()
            try #require(lstat(url.path, &info) == 0)
            var file = WatchedFile(path: url.path, info)
            file.made = Date(timeIntervalSinceNow: -86400)
            return file
        }

        func overwrite(_ count: Int = 5, with data: () -> Data = EncryptionWatchTests.noise, in folder: String = "Documents",
                       by actor: EncryptionEngine.Actor = EncryptionWatchTests.actor()) throws -> [EncryptionEvent] {
            for number in 0..<count { engine.note(.written, of: try write("\(UUID().uuidString)-\(number)", data(), in: folder), by: { actor }, at: start) }
            engine.finish()
            return engine.drain()
        }
    }

    static func noise() -> Data {
        var random = SplitMix64(seed: 1)
        return Data((0..<1_024).flatMap { _ in withUnsafeBytes(of: random.next().littleEndian, Array.init) })
    }

    static func actor(_ path: String = "/opt/locker", platform: Bool = false, user: uid_t = 501, pid: pid_t = 4242) -> EncryptionEngine.Actor {
        EncryptionEngine.Actor(execution: ProcessExecution(pid: pid, version: 7), realUser: user, effectiveUser: user,
                               process: CaptureProcess(path: path, isPlatformBinary: platform, pid: pid))
    }

    @Test func fiveFilesPauseTheProgramAndSaySo() throws {
        let fixture = try Fixture()
        #expect(try fixture.overwrite(4).isEmpty && fixture.fake.signals.isEmpty)
        let events = try fixture.overwrite(1)
        #expect(events.map(\.files) == [5] && events.first?.isPaused == true && events.first?.process.path == "/opt/locker")
        #expect(fixture.fake.signals == [SIGSTOP] && fixture.fake.saved.withLock { $0 } == events)
    }

    @Test func monitorOnlyReportsAndOffDoesNothing() throws {
        let monitor = try Fixture(mode: .monitor)
        #expect(try monitor.overwrite().map(\.isPaused) == [false] && monitor.fake.signals.isEmpty)
        #expect(try Fixture(mode: .off).overwrite(20).isEmpty)
    }

    @Test func onlyProgramsOfTheUserArePaused() throws {
        for (user, actor) in [(501 as uid_t?, Self.actor(user: 0)), (501, Self.actor(user: 502)), (nil, Self.actor()), (0, Self.actor(user: 0))] {
            let fixture = try Fixture(user: user)
            #expect(try fixture.overwrite(by: actor).map(\.isPaused) == [false] && fixture.fake.signals.isEmpty)
        }
    }

    @Test func aProgramThatGoesOnIsNotPausedAgain() throws {
        let fixture = try Fixture()
        #expect(try fixture.overwrite().map(\.isPaused) == [true])
        for number in 0..<5 {
            fixture.engine.note(.written, of: try fixture.write("later\(number)", Self.noise()), by: { Self.actor() }, at: Date(timeIntervalSinceNow: 40))
        }
        fixture.engine.finish()
        #expect(fixture.engine.drain().map(\.isPaused) == [false] && fixture.fake.signals == [SIGSTOP])
    }

    @Test func thePausedListOutlastsTheReportAndTheExtension() throws {
        let fixture = try Fixture()
        let event = try #require(try fixture.overwrite().first)
        #expect(fixture.engine.pausedPrograms(of: 501) == [event] && fixture.engine.pausedPrograms(of: 502).isEmpty)
        let next = EncryptionEngine(config: Fixture.config(.enforce), places: EncryptionPlaces(homes: []), processes: fixture.fake.processes)
        var old = event
        old.at = Date(timeIntervalSinceNow: -3600)
        next.restore([old])
        #expect(next.pausedPrograms(of: 501) == [old])
        fixture.fake.stopped.withLock { $0 = [] }
        #expect(next.pausedPrograms(of: 501).isEmpty)
    }

    @Test func aProgramThatStopsLateIsNotForgotten() throws {
        let fixture = try Fixture()
        _ = try fixture.overwrite()
        let still = fixture.fake.stopped.withLock { stopped in defer { stopped = [] }; return stopped }
        #expect(fixture.engine.pausedPrograms(of: 501).count == 1)
        fixture.fake.stopped.withLock { $0 = still }
        fixture.fake.look()
        #expect(fixture.engine.pausedPrograms(of: 501).count == 1)
        fixture.fake.stopped.withLock { $0 = [] }
        #expect(fixture.engine.pausedPrograms(of: 501).isEmpty)
    }

    @Test func aWeakerPolicyLetsProgramsGoOn() throws {
        for config in [Fixture.config(.monitor), Fixture.config(.off), Fixture.config(.enforce, [CaptureAccessRule(path: "/opt/locker", allow: true)])] {
            let fixture = try Fixture()
            _ = try fixture.overwrite()
            fixture.engine.update(config: Fixture.config(.enforce, [CaptureAccessRule(path: "/opt/other", allow: true)]))
            fixture.engine.finish()
            #expect(fixture.fake.signals == [SIGSTOP])
            fixture.engine.update(config: config)
            fixture.engine.finish()
            #expect(fixture.fake.signals == [SIGSTOP, SIGCONT] && fixture.engine.pausedPrograms(of: 501).isEmpty && fixture.fake.saved.withLock(\.isEmpty))
        }
    }

    @Test func nothingIsPausedWithoutARecordOrWithoutTheApp() throws {
        let full = try Fixture()
        full.fake.canSave.withLock { $0 = false }
        #expect(try full.overwrite().map(\.isPaused) == [false] && full.fake.signals.isEmpty && full.engine.pausedPrograms(of: 501).isEmpty)
        let closed = try Fixture()
        closed.engine.setUser(nil)
        #expect(try closed.overwrite().map(\.isPaused) == [false] && closed.fake.signals.isEmpty)
    }

    @Test func renamedRightAfterTheWriteStillCounts() throws {
        let fixture = try Fixture()
        for number in 0..<5 {
            let file = try fixture.write("a\(number)", Self.noise())
            var moved = file
            moved.path += ".locked"
            try FileManager.default.moveItem(atPath: file.path, toPath: moved.path)
            #expect(moved.isJustWritten())
            fixture.engine.note(.written, of: file, by: { Self.actor() })
            fixture.engine.note(.written, of: moved, by: { Self.actor() })
        }
        fixture.engine.finish()
        #expect(fixture.engine.drain().map(\.files) == [5])
    }

    @Test func ordinaryWritesDoNotCount() throws {
        let fixture = try Fixture()
        #expect(try fixture.overwrite(20, with: { Data(String(repeating: "Minutes of the meeting. ", count: 400).utf8) }).isEmpty)
        #expect(try fixture.overwrite(20, with: { Data("PK\u{3}\u{4}".utf8) + Self.noise() }).isEmpty)
        #expect(try fixture.overwrite(20, in: "Library/Caches").isEmpty)
        #expect(try fixture.overwrite(20, by: Self.actor("/usr/bin/zip", platform: true)).isEmpty)
        #expect(try fixture.overwrite(5, by: Self.actor("/usr/bin/perl", platform: true)).count == 1)
    }

    @Test func anAllowedProgramIsLeftAlone() throws {
        let allowed = CaptureAccessRule(path: "/opt/locker", allow: true)
        #expect(try Fixture(rules: [allowed]).overwrite(20).isEmpty)
        #expect(Fixture.config(.enforce, [allowed]).weakens(comparedTo: Fixture.config(.enforce)))
        #expect(Fixture.config(.monitor).weakens(comparedTo: Fixture.config(.enforce)))
        #expect(!Fixture.config(.enforce).weakens(comparedTo: Fixture.config(.monitor, [allowed])))
    }

    @Test func newFilesCountWithTheOldOnesRemoved() throws {
        let fixture = try Fixture()
        for number in 0..<5 {
            let old = try fixture.write("old\(number)", Data("text".utf8))
            var new = try fixture.write("old\(number).locked", Self.noise())
            new.made = Date()
            fixture.engine.note(.written, of: new, by: { Self.actor() })
            fixture.engine.note(.removed, of: old, by: { Self.actor() })
        }
        fixture.engine.finish()
        #expect(fixture.engine.drain().count == 1)
    }

    @Test func aFileThatIsAnotherByNowOrALinkIsNotRead() throws {
        let fixture = try Fixture()
        var file = try fixture.write("a", Self.noise())
        #expect(FileSample.looksEncrypted(file))
        let link = fixture.home.appendingPathComponent("Documents/link")
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: file.path)
        #expect(!FileSample.looksEncrypted(WatchedFile(path: link.path, device: file.device, number: file.number, isRegular: true, made: file.made, written: file.written)))
        file.number += 1
        #expect(!FileSample.looksEncrypted(file))
    }

    @Test func theReportCrossesTheConnection() throws {
        let event = EncryptionEvent(process: Self.actor().process, pidVersion: 7, user: 501, files: 5, path: "/Users/a/Documents/x", isPaused: true, at: Date(timeIntervalSince1970: 1000))
        let sent = EndpointReports(encryptions: [event])
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(sent))) == sent && !sent.isEmpty && sent.count == 1)
        #expect(sent.halves.flatMap(\.encryptions) == [event])
        var broken = event
        broken.path = ""
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(EndpointReports(encryptions: [broken])))) == nil)
    }

    @Test func aSplitBatchKeepsEveryKind() throws {
        let event = EncryptionEvent(process: Self.actor().process, pidVersion: 7, user: 501, files: 5, path: "/Users/a/x", isPaused: false, at: Date(timeIntervalSince1970: 1000))
        let telling = TellingLaunchEvent(launch: .gatekeeperOff, startedBy: "/bin/sh", at: Date(timeIntervalSince1970: 1000))
        let sent = EndpointReports(tellingLaunches: [telling], encryptions: [event])
        let size = try #require(EndpointIPC.encode(sent)).count
        let parts = EndpointIPC.batches(sent, limit: size - 1).compactMap(EndpointIPC.decodeReports)
        #expect(parts.flatMap(\.encryptions) == [event] && parts.flatMap(\.tellingLaunches) == [telling])
    }

    @Test func aProgramIsPausedAndGoesOn() async throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["60"]
        try process.run()
        defer { process.terminate() }
        let token = try #require(RunningProcess.auditToken(pid: process.processIdentifier))
        let execution = ProcessExecution(pid: process.processIdentifier, version: audit_token_to_pidversion(token))
        #expect(execution.signal(SIGSTOP) == 0)
        for _ in 0..<100 where execution.state != .stopped { try await Task.sleep(for: .milliseconds(20)) }
        #expect(execution.state == .stopped)
        #expect(execution.signal(SIGCONT) == 0)
        for _ in 0..<100 where execution.state == .stopped { try await Task.sleep(for: .milliseconds(20)) }
        #expect(execution.state != .stopped)
        #expect(ProcessExecution(pid: execution.pid, version: execution.version &+ 1).signal(SIGSTOP) == ESRCH)
    }
}
