import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Hosts file access and guard") struct HostsAccessTests {
    private let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-hosts-test-\(UUID().uuidString)")

    private final class Calls: @unchecked Sendable {
        var shells: [String] = []
    }

    private func model(content: String = "127.0.0.1 localhost\n", calls: Calls = Calls()) throws -> AppModel {
        try content.write(to: file, atomically: true, encoding: .utf8)
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.hostsPath = file.path
        m.hostsPrivilegedRun = { shell, _ in calls.shells.append(shell); return (0, "") }
        m.refreshHostsAccess()
        return m
    }

    private var onDisk: String { (try? String(contentsOf: file, encoding: .utf8)) ?? "" }

    @Test func switchingAProfileOnWritesItAtOnceWithoutAPassword() async throws {
        let calls = Calls()
        let m = try model(calls: calls)
        let work = try #require(m.addHostsProfile(name: "Work", content: "10.0.0.1 intranet.example\n"))
        await m.switchHostsProfile(work.id, true)
        #expect(onDisk == "10.0.0.1 intranet.example\n")
        #expect(m.activeHostsProfile?.id == work.id)
        #expect(calls.shells.isEmpty)
    }

    @Test func aHostsFileThatCouldNotBeKeptIsNotReplaced() async throws {
        let long = String(repeating: "0.0.0.0 ads.example\n", count: HostsFile.maxBytes / 20 + 1)
        let calls = Calls(), m = try model(content: long, calls: calls)
        let work = try #require(m.addHostsProfile(name: "Work", content: "10.0.0.1 intranet.example\n"))
        await m.switchHostsProfile(work.id, true)
        #expect(onDisk == long && m.hostsOriginal == nil && calls.shells.isEmpty)
        try Data([0x31, 0xff, 0xfe]).write(to: file)
        await m.applyHosts()
        #expect(try Data(contentsOf: file) == Data([0x31, 0xff, 0xfe]) && m.hostsOriginal == nil)
        try "127.0.0.1 localhost\n".write(to: file, atomically: true, encoding: .utf8)
        await m.applyHosts()
        #expect(onDisk == "10.0.0.1 intranet.example\n" && m.hostsOriginal == "127.0.0.1 localhost\n")
    }

    @Test func switchingTheProfileOffWritesBackWhatTheSystemHadBefore() async throws {
        let m = try model(content: "127.0.0.1 localhost\n")
        let work = try #require(m.addHostsProfile(name: "Work", content: "10.0.0.1 intranet.example\n"))
        await m.switchHostsProfile(work.id, true)
        await m.switchHostsProfile(work.id, false)
        #expect(onDisk == "127.0.0.1 localhost\n")
        #expect(m.activeHostsProfile == nil)
    }

    @Test func aFileThatCannotBeWrittenGoesThroughThePasswordRoute() async throws {
        let calls = Calls()
        let m = try model(calls: calls)
        try FileManager.default.setAttributes([.posixPermissions: 0o444], ofItemAtPath: file.path)
        m.refreshHostsAccess()
        #expect(!m.hostsCanWrite)
        let work = try #require(m.addHostsProfile(name: "Work", content: "10.0.0.1 intranet.example\n"))
        await m.switchHostsProfile(work.id, true)
        #expect(calls.shells.count == 1)
        #expect(calls.shells[0].contains("engf-hosts-") && calls.shells[0].contains("'\(file.path)'"))
    }

    @Test func theGuardWritesTheProfileBackWhenAnotherProgramChangesTheFile() async throws {
        let m = try model()
        let work = try #require(m.addHostsProfile(name: "Work", content: "10.0.0.1 intranet.example\n"))
        await m.switchHostsProfile(work.id, true)
        m.updateSettings { $0.hostsGuardEnabled = true }
        try "127.0.0.1 localhost\n0.0.0.0 ads.example\n".write(to: file, atomically: false, encoding: .utf8)
        await m.guardHostsOnce()
        #expect(onDisk == "10.0.0.1 intranet.example\n")
    }

    @Test func theGuardDoesNothingWhileItIsOff() async throws {
        let m = try model()
        let work = try #require(m.addHostsProfile(name: "Work", content: "10.0.0.1 intranet.example\n"))
        await m.switchHostsProfile(work.id, true)
        try "0.0.0.0 ads.example\n".write(to: file, atomically: false, encoding: .utf8)
        await m.guardHostsOnce()
        #expect(onDisk == "0.0.0.0 ads.example\n")
    }

    @Test func theGuardGivesUpAgainstAProgramThatKeepsChangingTheFile() async throws {
        let m = try model()
        let work = try #require(m.addHostsProfile(name: "Work", content: "10.0.0.1 intranet.example\n"))
        await m.switchHostsProfile(work.id, true)
        m.updateSettings { $0.hostsGuardEnabled = true }
        for _ in 0..<AppModel.hostsGuardRestoreLimit {
            try "0.0.0.0 ads.example\n".write(to: file, atomically: false, encoding: .utf8)
            await m.guardHostsOnce()
        }
        #expect(m.settings.hostsGuardEnabled)
        try "0.0.0.0 ads.example\n".write(to: file, atomically: false, encoding: .utf8)
        await m.guardHostsOnce()
        #expect(!m.settings.hostsGuardEnabled)
        #expect(onDisk == "0.0.0.0 ads.example\n")
    }

    @Test func accessIsGivenAndWithdrawnForThisAccountOnly() async throws {
        let calls = Calls()
        let m = try model(calls: calls)
        await m.grantHostsAccess()
        await m.revokeHostsAccess()
        #expect(calls.shells.count == 2)
        #expect(calls.shells[0].hasPrefix("/bin/chmod +a \"\(NSUserName()) allow "))
        #expect(calls.shells[1].hasPrefix("/bin/chmod -a \"\(NSUserName()) allow "))
        #expect(calls.shells.allSatisfy { $0.hasSuffix("'\(file.path)'") })
    }

    @Test func flushingTheCacheAsksForTheAdministrator() async throws {
        let calls = Calls()
        let m = try model(calls: calls)
        await m.flushDNS()
        #expect(calls.shells == ["/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder; true"])
    }
}
