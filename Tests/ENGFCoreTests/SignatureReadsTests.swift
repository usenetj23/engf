import Foundation
import os
import Testing
@testable import ENGFCore

private func wait(_ isSo: () -> Bool) async {
    let end = ContinuousClock.now + .seconds(10)
    while !isSo(), ContinuousClock.now < end { try? await Task.sleep(for: .milliseconds(3)) }
}

@Suite("Reads of signatures", .timeLimit(.minutes(5))) struct SignatureReadsTests {
    private static let second: UInt64 = 1_000_000_000

    private final class Stuck: Sendable {
        let gate = DispatchSemaphore(value: 0)
        let read = OSAllocatedUnfairLock(initialState: [String]())
        var paths: [String] { read.withLock { $0 } }

        func reads(isLocal: Bool = true, slowAfter: TimeInterval = 5) -> SignatureReads {
            SignatureReads(slowAfter: slowAfter, check: { [self] path, hash in
                read.withLock { $0.append(path) }
                if path.hasPrefix("/stuck") { gate.wait() }
                if path == "/pipe" { return nil }
                return hash == "good"
            }, volume: { path in
                var volume = MountedVolume(holding: "/")
                volume?.number = path.hasPrefix("/stuck") ? 1 : 2
                volume?.isLocal = isLocal
                return volume
            })
        }

        func waitUntilRead(_ count: Int) async { await wait { self.paths.count >= count } }
        func letGo() { for _ in 0..<1024 { gate.signal() } }
    }

    private func ask(_ reads: SignatureReads, _ path: String, _ hash: String = "good", within: UInt64 = 30 * second) async -> SignatureReads.Answer? {
        let answer = OSAllocatedUnfairLock(initialState: SignatureReads.Answer?.none)
        reads.prove(path: path, hash: hash, within: within) { given in answer.withLock { $0 = given } }
        await wait { answer.withLock { $0 != nil } }
        return answer.withLock { $0 }
    }

    @Test func aFileIsReadAndTheAnswerGiven() async {
        let volume = Stuck(), reads = volume.reads()
        #expect(await ask(reads, "/a") == .proven)
        #expect(await ask(reads, "/a", "bad") == .refused)
        #expect(await ask(reads, "/pipe") == .unreadable)
        #expect(volume.paths == ["/a", "/a", "/pipe"])
    }

    @Test func aVolumeThatIsNotLocalIsNeverRead() async {
        let volume = Stuck(), reads = volume.reads(isLocal: false)
        #expect(await ask(reads, "/a") == .notLocal && volume.paths.isEmpty)
    }

    @Test func aVolumeThatHangsHoldsNobodyUp() async {
        let volume = Stuck(), reads = volume.reads(slowAfter: 0.3)
        defer { volume.letGo() }
        async let first = ask(reads, "/stuck/1"), second = ask(reads, "/stuck/2")
        await volume.waitUntilRead(2)
        let started = ContinuousClock.now
        #expect(await ask(reads, "/stuck/3") == .slow)
        for number in 4..<40 { #expect(await ask(reads, "/stuck/\(number)") == .slow) }
        #expect(await ask(reads, "/a") == .proven)
        #expect(started.duration(to: .now) < .seconds(5) && volume.paths.filter { $0.hasPrefix("/stuck") }.count == 2)
        volume.letGo()
        #expect(await first == .proven)
        #expect(await second == .proven)
    }

    @Test func anEventInAHurryIsLateByItself() async {
        let volume = Stuck(), reads = volume.reads()
        defer { volume.letGo() }
        async let patient = ask(reads, "/stuck/1")
        await volume.waitUntilRead(1)
        #expect(await ask(reads, "/stuck/1", within: 1_000_000) == .late)
        async let other = ask(reads, "/stuck/2")
        await volume.waitUntilRead(2)
        volume.letGo()
        #expect(await patient == .proven)
        #expect(await other == .proven)
    }

    @Test func whoWaitsForAPlaceGetsThatOfASlowRead() async {
        let gate = DispatchSemaphore(value: 0)
        let reads = SignatureReads(slowAfter: 0.3, check: { path, _ in if path != "/5" { gate.wait() }; return true }, volume: { path in
            var volume = MountedVolume(holding: "/")
            volume?.number = UInt64(path.dropFirst()) ?? 0
            return volume
        })
        defer { for _ in 0..<4 { gate.signal() } }
        for number in 1...4 { reads.prove(path: "/\(number)", hash: "good", within: 30 * Self.second) { _ in } }
        #expect(await ask(reads, "/5") == .proven)
    }

    @Test func everyEventIsAnsweredOnceAndLeavesItsRoom() async {
        let volume = Stuck(), reads = volume.reads(slowAfter: 60)
        let answers = OSAllocatedUnfairLock(initialState: [Int: [SignatureReads.Answer]]())
        func fill(_ round: Int, within: (Int) -> UInt64) {
            for event in 0..<256 {
                reads.prove(path: "/stuck/\(round)/\(event % 8)", hash: "good", within: within(event)) { answer in answers.withLock { $0[round * 1000 + event, default: []].append(answer) } }
            }
        }
        func all(_ round: Int) -> [[SignatureReads.Answer]] { answers.withLock { answers in (0..<256).map { answers[round * 1000 + $0] ?? [] } } }
        fill(1) { $0 / 8 % 2 == 0 ? UInt64(20 + $0) * 1_000_000 : 30 * Self.second }
        await wait { answers.withLock { $0.count } >= 128 }
        #expect(all(1).enumerated().allSatisfy { $1 == ($0 / 8 % 2 == 0 ? [.late] : []) })
        let isBusy = OSAllocatedUnfairLock(initialState: false)
        for event in 0..<128 { reads.prove(path: "/stuck/1/\(event % 8)", hash: "good", within: 30 * Self.second) { answer in if answer == .busy { isBusy.withLock { $0 = true } } } }
        #expect(!isBusy.withLock { $0 })
        volume.letGo()
        await wait { answers.withLock { $0.count } >= 256 }
        #expect(answers.withLock { $0.count } == 256)
        fill(2) { _ in 30 * Self.second }
        await wait { answers.withLock { $0.count } >= 512 }
        #expect(all(1).enumerated().filter { $1 != ($0 / 8 % 2 == 0 ? [.late] : [.proven]) }.map(\.offset) == [])
        #expect(all(2).enumerated().filter { $1 != [.proven] }.map { "\($0)" } == [])
    }

    @Test func whoeverIsGivenUpIsAnsweredOnce() async {
        let volume = Stuck(), reads = volume.reads(slowAfter: 0.3)
        let answers = OSAllocatedUnfairLock(initialState: [SignatureReads.Answer]())
        for event in 0..<256 { reads.prove(path: "/stuck/\(event % 8)", hash: "good", within: 30 * Self.second) { answer in answers.withLock { $0.append(answer) } } }
        await wait { answers.withLock { $0.count } >= 192 }
        #expect(answers.withLock { $0 } == Array(repeating: .slow, count: 192))
        for event in 0..<192 { reads.prove(path: "/\(event % 6)", hash: "good", within: 30 * Self.second) { answer in answers.withLock { $0.append(answer) } } }
        volume.letGo()
        await wait { answers.withLock { $0.count } >= 256 + 192 }
        #expect(answers.withLock { $0.filter { $0 == .proven }.count } == 256)
    }

    @Test func manyEventsOfOneProgramCostOneRead() async {
        let volume = Stuck(), reads = volume.reads()
        let answers = OSAllocatedUnfairLock(initialState: [SignatureReads.Answer]())
        for isNotice in [false, true] {
            for _ in 0..<40 { reads.prove(path: "/stuck/a", hash: "good", isNotice: isNotice, within: 30 * Self.second) { answer in answers.withLock { $0.append(answer) } } }
        }
        #expect(answers.withLock { $0 } == Array(repeating: .busy, count: 16))
        #expect(await ask(reads, "/a") == .proven)
        volume.letGo()
        await wait { answers.withLock { $0.count } >= 80 }
        #expect(answers.withLock { $0.filter { $0 == .proven }.count } == 64 && volume.paths == ["/stuck/a", "/a"])
    }

    @Test func anAnswerThatTakesLongHoldsNobodyUp() async {
        let volume = Stuck(), reads = volume.reads(), slow = DispatchSemaphore(value: 0)
        defer { slow.signal(); slow.signal(); volume.letGo() }
        reads.prove(path: "/stuck/a", hash: "good", within: 1_000_000) { _ in slow.wait() }
        #expect(await ask(reads, "/stuck/a", within: Self.second / 20) == .late)
        reads.prove(path: "/stuck/a", hash: "good", within: 30 * Self.second) { _ in slow.wait() }
        async let last = ask(reads, "/stuck/a")
        await volume.waitUntilRead(1)
        volume.letGo()
        #expect(await last == .proven)
    }

    @Test func onlyAProofNamesAndOnlyANoticeIsLeftOut() {
        #expect(SignatureReads.Answer.allCases.map { $0.isNamed(isNotice: false) } == [true, false, false, false, false, false, false])
        #expect(SignatureReads.Answer.allCases.map { $0.isNamed(isNotice: true) } == [true, false, false, false, false, false, nil])
    }

    @Test func onlyAFileOfAProgramsSizeIsOpened() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-" + UUID().uuidString).path
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try #require(mkfifo(folder + "/pipe", 0o600) == 0 && FileManager.default.createFile(atPath: folder + "/file", contents: Data([1])))
        #expect(["/file", "/pipe", "", "/none"].map { CodeSignature.isReadable(folder + $0) } == [true, false, false, false])
        try #require(truncate(folder + "/file", 3 << 30) == 0)
        #expect(!CodeSignature.isReadable(folder + "/file"))
    }


    @Test func aNoticeSaysWhetherTheNameIsProven() async {
        let volume = Stuck(), reads = volume.reads(slowAfter: 0.3), proof = SignatureProof { _, _ in false }
        defer { volume.letGo() }
        func read(_ path: String, _ hash: String?, proven: Bool? = nil) -> SecretReadEvent {
            SecretReadEvent(process: CaptureProcess(path: path, signingID: "org.a", teamID: "T", isNameProven: proven, codeHash: hash), subject: "s", path: "/k", denied: true, at: Date())
        }
        _ = proof.check(path: "/known", hash: "seen")
        let notices = ProgramNotices(reports: [EndpointReports(secretReads: [read("/a", "good"), read("/b", "bad"), read("/stuck/c", "x"), read("/d", nil, proven: true), read("/e", nil), read("/known", "seen")].reversed())])
        let parts = OSAllocatedUnfairLock(initialState: [ProgramNotices]())
        notices.prove(within: Self.second / 5, by: reads, proof: proof) { part in parts.withLock { $0.append(part) } }
        await wait { parts.withLock { $0.count } >= 2 }
        func told(_ part: ProgramNotices?) -> [String: Bool?] {
            Dictionary(uniqueKeysWithValues: (part?.reports.flatMap(\.secretReads) ?? []).map { ($0.process.path, $0.process.isNameProven) })
        }
        let given = parts.withLock { $0 }, first = given.first, second = given.last
        #expect(told(first) == ["/d": true, "/e": nil, "/known": false] as [String: Bool?])
        #expect(told(second) == ["/a": true, "/b": false, "/stuck/c": nil] as [String: Bool?])
        #expect([first, second].allSatisfy { $0?.reports.flatMap(\.secretReads).allSatisfy { $0.process.codeHash == nil } == true })
        #expect(read("/known", "seen").process.settled(by: proof).isNameProven == false && read("/a", "new").process.settled(by: proof).isNameProven == nil)
    }

    @Test func aVolumeIsFoundWithoutAskingIt() throws {
        let root = try #require(MountedVolume(holding: "/")), devices = try #require(MountedVolume(holding: "/dev/null"))
        #expect(root.isLocal && root != devices && MountedVolume(holding: "/devices") == root && MountedVolume(holding: "/dev") == devices)
    }

    @Test func whatIsPausedIsNotToldToAnother() {
        func event(_ isPaused: Bool) -> EncryptionEvent { EncryptionEvent(process: CaptureProcess(path: "/a"), pidVersion: 1, user: 501, files: 1, path: "/b", isPaused: isPaused, at: Date()) }
        let notices = ProgramNotices(reports: [EndpointReports(encryptions: [event(true), event(false)])])
        #expect(notices.withoutPaused.reports.flatMap(\.encryptions).map(\.isPaused) == [false])
    }


    private static func program(_ team: String, proven: Bool? = nil) -> CaptureProcess {
        CaptureProcess(path: "/a", signingID: "org.a", teamID: team, isHardenedRuntime: true, isNameProven: proven)
    }
    private static let allowed = [CaptureAccessRule(signingID: "org.a", teamID: "GOOD", allow: true)]

    @Test func onlyWhatAnEntryAllowsIsLookedInto() throws {
        var config = CaptureAccessConfig(mode: .enforce, rules: Self.allowed, ownTeamID: "OWN", ownBundleID: "org.a")
        config.protectionMode = .enforce; config.watchesCanaries = true
        config.secretsMode = .enforce; config.secretRules = Self.allowed
        config.encryptionMode = .enforce; config.encryptionRules = Self.allowed
        let home = "/Users/ann", key = home + "/.ssh/id_ed25519"
        let capture = CaptureAccessEngine(config: config), secrets = SecretEngine(config: config, places: SecretPlaces(homes: [home], children: { _ in [] }))
        let files = FileProtectionEngine(config: config, places: ProtectedPlaces(homes: [home]))
        let folder = try #require(ProtectedPlaces(homes: [home]).dataFolders.first)
        let canaries = CanaryEngine(config: config, places: CanaryPlaces(homes: [], canaries: []))
        let encryption = EncryptionEngine(config: config, places: EncryptionPlaces(homes: [home]))
        func hangs(_ process: CaptureProcess) -> [Bool] {
            [capture.hangsOnProof(process), secrets.hangsOnProof(FileEvent(.read, (path: key, isExact: true)), by: { process }),
             files.hangsOnProof(.write, on: [folder + "/x"], isExact: true, by: { process }), canaries.hangsOnProof(process), encryption.hangsOnProof(process)]
        }
        #expect(hangs(Self.program("OTHER")) == [false, false, false, false, false])
        #expect(hangs(Self.program("GOOD")) == [true, true, false, false, true])
        #expect(hangs(Self.program("OWN")) == [true, true, true, true, true])
        #expect(hangs(Self.program("OWN", proven: true)) == hangs(Self.program("OTHER")) && hangs(Self.program("OWN", proven: false)) == hangs(Self.program("OTHER")))
        #expect(!secrets.hangsOnProof(FileEvent(.read, (path: home + "/notes", isExact: true)), by: { Self.program("OWN") }))
        #expect(capture.drainEvents().isEmpty && secrets.drain().isEmpty && files.drain().isEmpty)
    }

    @Test func aStarterIsLookedIntoWhenItCallsItselfOurs() {
        let engine = CaptureAccessEngine(config: CaptureAccessConfig(mode: .enforce, ownTeamID: "OWN", ownBundleID: "org.a"))
        let tcpdump = CaptureProcess(path: "/usr/sbin/tcpdump", signingID: "com.apple.tcpdump", isPlatformBinary: true)
        func names(_ team: String) -> UncheckedNames { UncheckedNames(named: CaptureResponsible(path: "/a", signingID: "org.a", teamID: team), codeHash: "00") }
        #expect(engine.hangsOnProof(tcpdump, responsible: names("OWN")) && !engine.hangsOnProof(tcpdump, responsible: names("OTHER")))
        #expect(names("OWN").program == CaptureResponsible(path: "/a", signingID: nil, teamID: nil))
    }

    @Test func namesNobodyCheckedStayOutOfTheTable() {
        let table = CaptureProcessTable(), shell = CaptureResponsible(path: "/bin/sh", signingID: "sh", teamID: nil)
        table.executed(pid: 7, version: 1, as: shell)
        table.replaced(pid: 7, version: 2)
        #expect(table.count == 0 && table.lookup(pid: 7, version: 2) == nil && table.lookup(pid: 7, version: 1) == shell)
        let names = UncheckedNames(named: shell, codeHash: "00")
        table.learned(RunningProcess(pid: 7, version: 2, program: names.program, unchecked: names))
        #expect(table.lookup(pid: 7, version: 2) == nil)
        table.learned(RunningProcess(pid: 7, version: 2, program: shell))
        #expect(table.lookup(pid: 7, version: 2) == shell)
    }
}
