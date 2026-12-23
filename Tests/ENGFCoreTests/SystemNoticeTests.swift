import Foundation
import Testing
@testable import ENGFCore

struct SystemNoticeTests {
    private let at = Date(timeIntervalSince1970: 1_000)

    private func login(_ address: String?, ok: Bool = true, user: String? = "ann") -> SystemNotice {
        SystemNotice(kind: .remoteLogin, at: at, name: "sshd", address: address, user: user, succeeded: ok)
    }

    @Test func guessedPasswordsBecomeOneNoticeWithACount() {
        let queue = SystemNoticeQueue()
        for user in ["root", "admin", "ann"] { queue.add(login("203.0.113.9", ok: false, user: user)) }
        queue.add(login("203.0.113.9"))
        queue.add(login("203.0.113.8", ok: false))
        #expect(queue.drain().map(\.count) == [3, 1, 1] && queue.drain().isEmpty)
    }

    @Test func severityOfALoginFollowsWhereItCameFrom() throws {
        func severity(_ notice: SystemNotice, failures: Int = 0) -> AlertSeverity? {
            SystemNoticeFindings.finding(for: notice, program: nil, failures: failures)?.severity
        }
        #expect(severity(login("192.168.1.4")) == .info)
        #expect(severity(login("203.0.113.9")) == .warning && severity(login(nil)) == .warning)
        #expect(severity(login("203.0.113.9", ok: false), failures: 1) == .info)
        #expect(severity(login("192.168.1.4", ok: false), failures: FailedLoginTally.warningCount) == .warning)
        let finding = try #require(SystemNoticeFindings.finding(for: login("203.0.113.9"), program: nil))
        #expect(finding.entity == "203.0.113.9" && finding.appNames == ["sshd"] && finding.message.contains("ann"))
    }

    @Test func failuresAreCountedPerAddressWithinTheWindow() {
        var tally = FailedLoginTally()
        var many = login("203.0.113.9", ok: false); many.count = 4
        #expect(tally.record(many) == 4)
        #expect(tally.record(login("203.0.113.8", ok: false)) == 1)
        #expect(tally.record(many) == 8)
        var later = many; later.at = at.addingTimeInterval(FailedLoginTally.window + 1); later.count = 1
        #expect(tally.record(later) == 1)
    }

    @Test func aLaunchItemIsNewOnceOrWhenItsProgramChanges() {
        var ledger = LaunchItemLedger()
        var item = SystemNotice(kind: .launchItem, at: at, name: "/Library/LaunchDaemons/a.plist", path: "/opt/a")
        let first = ledger.record(item), again = ledger.record(item)
        #expect(first && !again)
        item.path = "/opt/b"
        let changed = ledger.record(item)
        #expect(changed)
    }

    @Test(arguments: SystemNotice.Kind.allCases) func everyKindHasAFindingWithoutDashes(kind: SystemNotice.Kind) throws {
        let notice = SystemNotice(kind: kind, at: at, name: kind == .permission ? WatchedPermission.accessibility.rawValue : "thing",
                                  path: "/opt/thing", signingID: "org.thing", teamID: "ABCDE12345", addedBy: "/usr/bin/installer")
        let finding = try #require(SystemNoticeFindings.finding(for: notice, program: "Thing"))
        #expect((finding.severity == .critical) == (kind == .malware))
        for text in [finding.message, finding.kind.title, finding.kind.builtInExplanation] {
            #expect(!text.isEmpty && !text.contains { "\u{2014}\u{2013}\u{00B7}\u{2022}".contains($0) }, "\(text)")
        }
    }

    @Test func reportsRoundTripInBatchesAndBadOnesAreRefused() throws {
        let process = CaptureProcess(path: "/opt/tool")
        let change = FileProtectionEvent(process: process, action: .write, path: "/x", denied: true, at: at)
        let sent = EndpointReports(fileChanges: (0..<9).map { _ in change }, notices: (0..<7).map { _ in login("203.0.113.9") })
        let whole = try #require(EndpointIPC.encode(sent))
        #expect(EndpointIPC.decodeReports(whole) == sent)
        let batches = EndpointIPC.batches(sent, limit: whole.count / 3)
        #expect(batches.count > 1 && batches.allSatisfy { $0.count <= whole.count / 3 })
        let parts = batches.compactMap { EndpointIPC.decodeReports($0) }
        #expect(parts.flatMap(\.fileChanges).count == 9 && parts.flatMap(\.notices).count == 7)
        #expect(EndpointIPC.batches(EndpointReports()).isEmpty && EndpointIPC.batches(sent, limit: 10).isEmpty)

        var long = login(nil); long.user = String(repeating: "a", count: 5_000)
        var negative = login(nil); negative.count = -1
        for bad in [long, negative] {
            #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(EndpointReports(notices: [bad])))) == nil)
        }
        #expect(EndpointIPC.decodeReports(Data("{}".utf8)) == nil)
        let queue = SystemNoticeQueue()
        queue.add(long)
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(EndpointReports(notices: queue.drain())))) != nil)
    }


    @Test func aPolicySavedBeforeTheOtherCapabilitiesStillLoads() throws {
        let old = try #require(CaptureAccessConfig(data: Data(#"{"mode":"enforce","rules":[],"ownBundleID":"a"}"#.utf8)))
        #expect(old.mode == .enforce && old.protectionMode == .off && !old.systemNotices && !old.isOff)
        #expect(CaptureAccessConfig(ownBundleID: "").isOff)
    }

    @Test func onlyLessProtectionNeedsAPassword() {
        let base = CaptureAccessConfig(ownBundleID: "a", protectionMode: .monitor, systemNotices: true)
        var lower = base; lower.protectionMode = .off
        var higher = base; higher.protectionMode = .enforce
        var quiet = base; quiet.systemNotices = false
        #expect(lower.weakens(comparedTo: base) && !higher.weakens(comparedTo: base) && !quiet.weakens(comparedTo: base))
    }

    @Test func oneFaultyClientDoesNotHideARunningOne() {
        #expect(EndpointCapabilities(capture: .failed, notices: .running).overall == .running)
        #expect(EndpointCapabilities(protection: .needsFullDiskAccess).overall == .needsFullDiskAccess)
        #expect(EndpointCapabilities().overall == .starting)
        #expect(EndpointCapabilities(capture: .running, notices: .needsFullDiskAccess).canRetry)
    }

    @Test func noticesAloneKeepTheExtensionActive() {
        let notices = CaptureAccessConfig(ownBundleID: "a", systemNotices: true)
        let states = EndpointCapabilities(notices: .running)
        var machine = EndpointLifecycle(unavailable: nil)
        _ = machine.handle(.wish(notices))
        _ = machine.handle(.activation(.completed))
        _ = machine.handle(.registered(EndpointStatus(client: .starting)))
        let effects = machine.handle(.policyAnswer(.accepted, inForce: notices, capabilities: states))
        #expect(machine.state == .active && effects.contains(.reportCapabilities(states)))
        _ = machine.handle(.registered(EndpointStatus(client: .running, capabilities: states, policy: notices)))
        #expect(machine.state == .active)
    }
}

struct LaunchItemEnvironmentTests {
    private let at = Date(timeIntervalSince1970: 1_000)

    private func list(_ environment: [String: String]?) throws -> Data {
        var item: [String: Any] = ["Label": "org.example.agent", "ProgramArguments": ["/opt/agent"]]
        if let environment { item["EnvironmentVariables"] = environment }
        return try PropertyListSerialization.data(fromPropertyList: item, format: .binary, options: 0)
    }

    @Test func onlyTheInsertedLibrariesAreTaken() throws {
        #expect(LaunchItemEnvironment.insertedLibraries(inPropertyList: try list(["DYLD_INSERT_LIBRARIES": " /tmp/x.dylib "])) == "/tmp/x.dylib")
        #expect(LaunchItemEnvironment.insertedLibraries(inPropertyList: try list(["PATH": "/usr/bin", "TOKEN": "secret"])) == nil)
        #expect(LaunchItemEnvironment.insertedLibraries(inPropertyList: try list(nil)) == nil)
        #expect(LaunchItemEnvironment.insertedLibraries(inPropertyList: try list(["DYLD_INSERT_LIBRARIES": " "])) == nil)
        #expect(LaunchItemEnvironment.insertedLibraries(inPropertyList: Data("not a list".utf8)) == nil)
    }

    @Test func onlyARegularFileOfModestSizeIsRead() throws {
        let temporary = try #require(realpath(FileManager.default.temporaryDirectory.path, nil))
        defer { free(temporary) }
        let folder = URL(fileURLWithPath: String(cString: temporary)).appendingPathComponent("engf-launch-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let plain = folder.appendingPathComponent("a.plist"), empty = folder.appendingPathComponent("empty.plist")
        let pipe = folder.appendingPathComponent("pipe.plist"), large = folder.appendingPathComponent("large.plist")
        let text = folder.appendingPathComponent("text.plist")
        try list(["DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"]).write(to: plain)
        try list(nil).write(to: empty)
        try Data("not a list".utf8).write(to: text)
        #expect(mkfifo(pipe.path, 0o600) == 0)
        try Data(count: PropertyListFile.maximumSize + 1).write(to: large)
        #expect(LaunchItemEnvironment.reading(atPath: plain.path, owner: getuid()) == .inserted("/tmp/x.dylib"))
        #expect(LaunchItemEnvironment.reading(atPath: empty.path, owner: getuid()) == .nothing)
        for refused in [pipe, large, text, folder, folder.appendingPathComponent("missing.plist")] {
            #expect(LaunchItemEnvironment.reading(atPath: refused.path, owner: getuid()) == .unreadable, "\(refused.lastPathComponent)")
        }
        #expect(PropertyListFile.read(atPath: FileManager.default.temporaryDirectory.appendingPathComponent("none").path) == nil)
    }

    @Test func aLinkedFolderOrPropertyListIsReadWhereItLeads() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-launch-\(UUID().uuidString)")
        let real = folder.appendingPathComponent("real")
        try FileManager.default.createDirectory(at: real, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let plain = real.appendingPathComponent("a.plist")
        try list(["DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"]).write(to: plain)
        let linkedFolder = folder.appendingPathComponent("LaunchAgents"), linkedFile = real.appendingPathComponent("link.plist")
        try FileManager.default.createSymbolicLink(at: linkedFolder, withDestinationURL: real)
        try FileManager.default.createSymbolicLink(at: linkedFile, withDestinationURL: plain)
        for path in [plain.path, linkedFolder.appendingPathComponent("a.plist").path, linkedFile.path, linkedFolder.appendingPathComponent("link.plist").path] {
            #expect(LaunchItemEnvironment.reading(atPath: path, owner: getuid()) == .inserted("/tmp/x.dylib"), "\(path)")
            #expect(PropertyListFile.read(atPath: path) == nil, "\(path)")
        }
        let pipe = real.appendingPathComponent("pipe"), toPipe = real.appendingPathComponent("pipe.plist")
        #expect(mkfifo(pipe.path, 0o600) == 0)
        try FileManager.default.createSymbolicLink(at: toPipe, withDestinationURL: pipe)
        let dangling = real.appendingPathComponent("dangling.plist")
        try FileManager.default.createSymbolicLink(at: dangling, withDestinationURL: real.appendingPathComponent("gone.plist"))
        #expect(LaunchItemEnvironment.reading(atPath: toPipe.path, owner: getuid()) == .unreadable)
        #expect(LaunchItemEnvironment.reading(atPath: dangling.path, owner: getuid()) == .unreadable)
    }

    @Test func aPropertyListOfAnotherUserIsUnreadable() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-launch-\(UUID().uuidString).plist")
        try list(["DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"]).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        #expect(LaunchItemEnvironment.reading(atPath: file.path, owner: getuid()) == .inserted("/tmp/x.dylib"))
        if getuid() != 0 {
            #expect(LaunchItemEnvironment.reading(atPath: file.path, owner: getuid() + 1) == .unreadable)
        }
    }

    @Test func aReadThatDoesNotAnswerIsUnreadableInTime() async {
        let slow = await withCheckedContinuation { done in
            LaunchItemEnvironment.reading(timeout: 0.1, read: { Thread.sleep(forTimeInterval: 1); return .inserted("late") }) { done.resume(returning: $0) }
        }
        #expect(slow == .unreadable)
        let quick = await withCheckedContinuation { done in
            LaunchItemEnvironment.reading(timeout: 5, read: { .inserted("/tmp/x.dylib") }) { done.resume(returning: $0) }
        }
        #expect(quick == .inserted("/tmp/x.dylib"))
    }

    @Test func aReadBeyondTheHungOnesIsUnreadableAtOnce() async {
        let pending = PendingReads(limit: LaunchItemEnvironment.maximumPending)
        let release = DispatchSemaphore(value: 0)
        defer { (0..<LaunchItemEnvironment.maximumPending).forEach { _ in release.signal() } }
        for _ in 0..<LaunchItemEnvironment.maximumPending {
            LaunchItemEnvironment.reading(timeout: 60, pending: pending, read: { release.wait(); return .nothing }) { _ in }
        }
        let start = ContinuousClock.now
        let fifth = await withCheckedContinuation { done in
            LaunchItemEnvironment.reading(timeout: 60, pending: pending, read: { .inserted("never") }) { done.resume(returning: $0) }
        }
        #expect(fifth == .unreadable)
        #expect(ContinuousClock.now - start < .seconds(1))
    }

    @Test func anUnreadableItemIsAWarningAndNewAgain() throws {
        var ledger = LaunchItemLedger()
        var item = SystemNotice(kind: .launchItem, at: at, name: "/Library/LaunchDaemons/a.plist", path: "/opt/a", isManaged: true)
        _ = ledger.record(item)
        item.isEnvironmentUnreadable = true
        let unreadable = ledger.record(item), again = ledger.record(item)
        #expect(unreadable && !again)
        let finding = try #require(SystemNoticeFindings.finding(for: item, program: "a"))
        #expect(finding.severity == .warning && finding.message.contains("could not be read"))
        item.isEnvironmentUnreadable = nil
        let readableAgain = ledger.record(item)
        #expect(!readableAgain)
        #expect(SystemNoticeFindings.finding(for: item, program: "a")?.severity == .info)
    }

    @Test func aNoticeOfAnEarlierExtensionDecodesWithoutTheMark() throws {
        let notice = SystemNotice(kind: .launchItem, at: at, name: "/a.plist", path: "/opt/a")
        var object = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(notice)) as? [String: Any])
        object["isEnvironmentUnreadable"] = nil
        let decoded = try JSONDecoder().decode(SystemNotice.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(decoded.isEnvironmentUnreadable == nil && decoded.name == "/a.plist")
    }

    @Test func anInsertedLibraryMakesAKnownItemNewAndAWarning() throws {
        var ledger = LaunchItemLedger()
        var item = SystemNotice(kind: .launchItem, at: at, name: "/Library/LaunchDaemons/a.plist", path: "/opt/a", isManaged: true)
        _ = ledger.record(item)
        item.insertedLibraries = "/tmp/x.dylib"
        let changed = ledger.record(item), again = ledger.record(item)
        #expect(changed && !again)
        let finding = try #require(SystemNoticeFindings.finding(for: item, program: "a"))
        #expect(finding.severity == .warning && finding.message.contains("DYLD_INSERT_LIBRARIES loads /tmp/x.dylib"))
        item.insertedLibraries = nil
        #expect(SystemNoticeFindings.finding(for: item, program: "a")?.severity == .info)
    }

    @Test func aRemovedLibraryIsNotedWithoutAReport() {
        var ledger = LaunchItemLedger()
        var item = SystemNotice(kind: .launchItem, at: at, name: "/Library/LaunchDaemons/a.plist", path: "/opt/a", insertedLibraries: "/tmp/x.dylib")
        _ = ledger.record(item)
        item.insertedLibraries = nil
        let removed = ledger.record(item)
        item.insertedLibraries = "/tmp/x.dylib"
        let addedAgain = ledger.record(item)
        item.insertedLibraries = nil
        item.path = "/opt/b"
        let otherProgram = ledger.record(item)
        #expect(!removed && addedAgain && otherProgram)
    }

    @Test func aLongLibraryListIsCutBeforeItLeaves() {
        let notice = SystemNotice(kind: .launchItem, at: at, name: "/a.plist", insertedLibraries: String(repeating: "x", count: 5_000))
        #expect(!notice.isPlausible && notice.reported.isPlausible)
    }
}
