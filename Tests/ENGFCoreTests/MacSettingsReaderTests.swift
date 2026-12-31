import Foundation
import Testing
@testable import ENGFCore

private struct StubRunner: SecurityCommandRunner {
    var outputs: [String: (stdout: String, exitCode: Int32)] = [:]
    var merged: [String: (stdout: String, exitCode: Int32)] = [:]

    static func key(_ executable: String, _ args: [String]) -> String { ([executable] + args).joined(separator: " ") }

    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        outputs[Self.key(executable, args)] ?? ("", 1)
    }

    func runMergingStandardError(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        merged[Self.key(executable, args)] ?? ("", 1)
    }
}

private struct FixtureSources: MacSettingsSources {
    var files: [String: MacFileRead] = [:]
    var preferences: [String: MacPreferenceValue] = [:]
    var stub = StubRunner()
    var runner: any SecurityCommandRunner { stub }

    func file(atPath path: String) -> MacFileRead { files[path] ?? .missing }
    func preference(_ key: String, domain: String, scope: MacPreferenceScope) -> MacPreferenceValue? {
        preferences["\(domain) \(key)"]
    }
}

private func plist(_ object: Any) -> MacFileRead {
    .data((try? PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)) ?? Data())
}

private let fw = SecurityCheckCommands.socketfilterfw
private let daemons = MacSettingsReader.launchDaemonsDirectory

private func measuredMac() -> FixtureSources {
    var sources = FixtureSources()
    sources.stub.outputs = [
        StubRunner.key(fw, ["--getglobalstate"]): ("Firewall is enabled. (State = 1)\n", 0),
        StubRunner.key(fw, ["--getstealthmode"]): ("Firewall stealth mode is on\n", 0),
        StubRunner.key(fw, ["--getblockall"]): ("Firewall has block all state set to disabled.\n", 0),
        StubRunner.key(fw, ["--getallowsigned"]): ("Automatically allow built-in signed software ENABLED.\nAutomatically allow downloaded signed software ENABLED.\n", 0),
        StubRunner.key(MacSettingsReader.cupsctl, []): ("_share_printers=0\n", 0),
    ]
    sources.files = [
        MacSettingsReader.launchdOverridesPath: plist(["com.apple.screensharing": false, "com.openssh.sshd": true]),
        daemons + "com.apple.screensharing.plist": plist(["Disabled": true]),
        daemons + "com.apple.smbd.plist": plist(["Disabled": true]),
        daemons + "ssh.plist": plist(["Disabled": true]),
        daemons + "com.apple.eppc.plist": plist(["Disabled": true]),
        daemons + "org.apache.httpd.plist": plist(["Disabled": true]),
        MacSettingsReader.remoteManagementPath: .data(Data("enabled\n".utf8)),
    ]
    sources.preferences = [
        "com.apple.sharingd DiscoverableMode": .string("Off"),
        "com.apple.amp.mediasharingd home-sharing-enabled": .number(1),
        "com.apple.amp.mediasharingd public-sharing-enabled": .number(0),
        "com.apple.amp.mediasharingd photo-sharing-enabled": .number(0),
        "com.apple.RemoteManagement VNCLegacyConnectionsEnabled": .bool(true),
        "com.apple.RemoteManagement allowInsecureDH": .bool(true),
    ]
    return sources
}

@Suite("MacSettingsReader") struct MacSettingsReaderTests {
    @Test func readsTheMeasuredMac() {
        let settings = MacSettingsReader.read(sources: measuredMac())
        #expect(settings.firewall == .on)
        #expect(settings.stealthMode == .on)
        #expect(settings.blockAllIncoming == .off)
        #expect(settings.allowsSignedDownloads == .on)
        #expect(settings.airDrop == .off && settings.airDropEveryone == .off)
        #expect(settings.screenSharing == .on)
        #expect(settings.remoteLogin == .off)
        #expect(settings.fileSharing == .off, "no override: the job file's Disabled decides")
        #expect(settings.remoteAppleEvents == .off)
        #expect(settings.httpServer == .off)
        #expect(settings.remoteManagement == .on)
        #expect(settings.internetSharing == .off, "no NAT file")
        #expect(settings.nfsExports == .off, "no exports file")
        #expect(settings.printerSharing == .off)
        #expect(settings.mediaSharing == .on && settings.mediaPublicSharing == .off)
        #expect(settings.vncLegacyPasswords == .on && settings.insecureKeyExchange == .on)
        #expect(settings.airPlayReceiver == .unknown, "no key: the sockets decide")
        #expect(settings.smbGuestAccess == .unknown && settings.sshPasswordLogin == .unknown, "not read while the service is off")
    }

    @Test func missingOverridesFileGivesUnknownForLaunchdJobs() {
        var sources = measuredMac()
        sources.files[MacSettingsReader.launchdOverridesPath] = .missing
        let settings = MacSettingsReader.read(sources: sources)
        #expect(settings.screenSharing == .unknown && settings.remoteLogin == .unknown && settings.fileSharing == .unknown)
    }

    @Test func missingJobFileGivesUnknown() {
        var sources = measuredMac()
        sources.files[daemons + "com.apple.smbd.plist"] = .missing
        #expect(MacSettingsReader.read(sources: sources).fileSharing == .unknown)
    }

    @Test func jobWithoutDisabledKeyIsOn() {
        var sources = measuredMac()
        sources.files[daemons + "org.apache.httpd.plist"] = plist(["Label": "org.apache.httpd"])
        #expect(MacSettingsReader.read(sources: sources).httpServer == .on)
    }

    @Test func unknownFormatsGiveUnknown() {
        var sources = measuredMac()
        sources.files[MacSettingsReader.launchdOverridesPath] = .data(Data("not a property list".utf8))
        sources.files[MacSettingsReader.remoteManagementPath] = .data(Data("maybe".utf8))
        sources.files[MacSettingsReader.natPath] = .data(Data([0, 1, 2]))
        sources.files[MacSettingsReader.exportsPath] = .unreadable
        sources.preferences["com.apple.sharingd DiscoverableMode"] = .number(3)
        sources.stub.outputs[StubRunner.key(fw, ["--getstealthmode"])] = ("Stealth: who knows\n", 0)
        sources.stub.outputs[StubRunner.key(MacSettingsReader.cupsctl, [])] = ("_share_printers=perhaps\n", 0)
        let settings = MacSettingsReader.read(sources: sources)
        #expect(settings.screenSharing == .unknown)
        #expect(settings.remoteManagement == .unknown)
        #expect(settings.internetSharing == .unknown)
        #expect(settings.nfsExports == .unknown)
        #expect(settings.airDrop == .unknown)
        #expect(settings.stealthMode == .unknown)
        #expect(settings.printerSharing == .unknown)
    }

    @Test func overrideOfAnotherTypeIsUnknown() {
        var sources = measuredMac()
        sources.files[MacSettingsReader.launchdOverridesPath] = plist(["com.apple.screensharing": "no"])
        #expect(MacSettingsReader.read(sources: sources).screenSharing == .unknown)
    }

    @Test func internetSharingAndExports() {
        var sources = measuredMac()
        sources.files[MacSettingsReader.natPath] = plist(["NAT": ["Enabled": 1]])
        sources.files[MacSettingsReader.exportsPath] = .data(Data("# comment\n\n/Users/Shared -ro\n".utf8))
        let settings = MacSettingsReader.read(sources: sources)
        #expect(settings.internetSharing == .on)
        #expect(settings.nfsExports == .on)
        sources.files[MacSettingsReader.exportsPath] = .data(Data("# only a comment\n".utf8))
        #expect(MacSettingsReader.read(sources: sources).nfsExports == .off)
    }

    @Test func failingToolsGiveUnknown() {
        var sources = measuredMac()
        sources.stub.outputs = [:]
        let settings = MacSettingsReader.read(sources: sources)
        #expect(settings.firewall == .unknown && settings.stealthMode == .unknown)
        #expect(settings.blockAllIncoming == .unknown && settings.allowsSignedDownloads == .unknown)
        #expect(settings.printerSharing == .unknown)
    }

    @Test func timedOutToolGivesUnknown() {
        var sources = measuredMac()
        sources.stub.outputs[StubRunner.key(fw, ["--getglobalstate"])] = ("", SystemSecurityCommandRunner.timedOutExitCode)
        #expect(MacSettingsReader.read(sources: sources).firewall == .unknown)
    }

    @Test func firewallFallsBackToGlobalStateOnly() {
        var sources = measuredMac()
        sources.stub.outputs = [:]
        sources.preferences["com.apple.alf globalstate"] = .number(0)
        sources.preferences["com.apple.alf stealthenabled"] = .number(1)
        sources.preferences["com.apple.alf allowsignedenabled"] = .number(1)
        let settings = MacSettingsReader.read(sources: sources)
        #expect(settings.firewall == .off)
        #expect(settings.stealthMode == .unknown)
        #expect(settings.allowsSignedDownloads == .unknown)
    }

    @Test func blockAllIsReadAsTheFirewallStateTwo() {
        #expect(MacSettingSource.firewall.state(("Firewall is blocking all non-essential incoming connections. (State = 2)", 0)) == .on)
        #expect(MacSettingSource.firewall.state(("Firewall is disabled. (State = 0)", 0)) == .off)
    }

    @Test func remoteLoginReadsSSHLoginsInCamelCase() {
        var sources = measuredMac()
        sources.files[MacSettingsReader.launchdOverridesPath] = plist(["com.openssh.sshd": false])
        sources.stub.outputs[StubRunner.key(MacSettingsReader.sshd, ["-G"])] = (
            "Port 22\nPermitRootLogin prohibit-password\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\nHostKey /etc/ssh/ssh_host_ed25519_key\n", 0)
        let settings = MacSettingsReader.read(sources: sources)
        #expect(settings.remoteLogin == .on)
        #expect(settings.sshPasswordLogin == .on)
        #expect(settings.sshRootLogin == .on && settings.sshRootLoginKeysOnly)
    }

    @Test func sshKeysOnly() {
        func logins(_ output: String, exitCode: Int32 = 0) -> MacSettings {
            var sources = measuredMac()
            sources.stub.outputs[StubRunner.key(MacSettingsReader.sshd, ["-G"])] = (output, exitCode)
            return MacSettingsReader.read(sources: sources, openPorts: [22])
        }
        let keys = logins("passwordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin no\n")
        #expect(keys.sshPasswordLogin == .off && keys.sshRootLogin == .off && !keys.sshRootLoginKeysOnly)
        #expect(logins("permitrootlogin without-password\n").sshRootLoginKeysOnly)
        let yes = logins("permitrootlogin yes\n")
        #expect(yes.sshRootLogin == .on && !yes.sshRootLoginKeysOnly)
        let failed = logins("permitrootlogin yes\n", exitCode: 255)
        #expect(failed.sshPasswordLogin == .unknown && failed.sshRootLogin == .unknown)
    }

    @Test func openPortReadsDependentSettings() {
        var sources = measuredMac()
        sources.stub.merged[StubRunner.key(MacSettingsReader.sysadminctl, ["-smbGuestAccess", "status"])] =
            ("2026-12-19 10:00:00.000 sysadminctl[1:2] SMB guest access disabled.\n", 0)
        let settings = MacSettingsReader.read(sources: sources, openPorts: [445, 631])
        #expect(settings.smbGuestAccess == .off)
        #expect(settings.printerSharing == .on, "a printer socket outside loopback is sharing")
    }

    @Test func airDropEveryone() {
        var sources = measuredMac()
        sources.preferences["com.apple.sharingd DiscoverableMode"] = .string("Everyone")
        let settings = MacSettingsReader.read(sources: sources)
        #expect(settings.airDrop == .on && settings.airDropEveryone == .on)
    }

    @Test func mediaSharingWithoutKeysIsUnknown() {
        var sources = measuredMac()
        for key in ["home-sharing-enabled", "public-sharing-enabled", "photo-sharing-enabled"] {
            sources.preferences["com.apple.amp.mediasharingd \(key)"] = nil
        }
        #expect(MacSettingsReader.read(sources: sources).mediaSharing == .unknown)
    }
}

@Suite("SystemSecurityCommandRunner") struct SystemSecurityCommandRunnerTests {
    @Test func stopsAHungCommand() {
        let start = Date()
        let marker = "10.\(Int.random(in: 100_000...999_999))"
        let result = SystemSecurityCommandRunner(timeout: 0.2).run("/bin/sleep", [marker])
        #expect(result.exitCode == SystemSecurityCommandRunner.timedOutExitCode)
        #expect(Date().timeIntervalSince(start) < 3)
        #expect(SystemSecurityCommandRunner().run("/usr/bin/pgrep", ["-f", "sleep \(marker)"]).exitCode == 1)
    }

    @Test func aBrokenByteHidesNothingAndTooMuchIsNothing() {
        let broken = SystemSecurityCommandRunner().run("/usr/bin/printf", ["a\\377b"])
        #expect(broken.stdout == "a\u{fffd}b" && broken.exitCode == 0)
        let endless = SystemSecurityCommandRunner().run("/bin/dd", ["if=/dev/zero", "bs=1048576", "count=17"])
        #expect(endless.stdout.isEmpty && endless.exitCode == SystemSecurityCommandRunner.tooLongExitCode)
    }

    @Test func largeOutputDoesNotBlockTheWait() {
        let result = SystemSecurityCommandRunner().run("/bin/dd", ["if=/dev/zero", "bs=1024", "count=1024"])
        #expect(result.exitCode == 0 && result.stdout.utf8.count == 1_048_576)
    }

    @Test func returnsOutputAndExitCode() {
        let result = SystemSecurityCommandRunner().run("/bin/echo", ["ready"])
        #expect(result.exitCode == 0 && result.stdout == "ready\n")
    }

    @Test func mergesStandardErrorOnlyWhenAsked() {
        let runner = SystemSecurityCommandRunner()
        #expect(runner.run("/bin/ls", ["/nonexistent-engf"]).stdout.isEmpty)
        #expect(!runner.runMergingStandardError("/bin/ls", ["/nonexistent-engf"]).stdout.isEmpty)
    }

    @Test func refusesARelativePath() {
        #expect(SystemSecurityCommandRunner().run("sleep", ["1"]).exitCode == -1)
    }
}

@Suite("MacSettingsReader live") struct MacSettingsReaderLiveTests {
    @Test func timesOneFullRead() {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let clock = ContinuousClock()
        var settings = MacSettings()
        let elapsed = clock.measure { settings = MacSettingsReader.read(sources: SystemMacSettingsSources()) }
        let states = Mirror(reflecting: settings).children.compactMap { $0.value as? MacSettingState }
        let counts = Dictionary(grouping: states, by: \.self).mapValues(\.count)
        print("MacSettingsReader full read: \(elapsed), on \(counts[.on] ?? 0), off \(counts[.off] ?? 0), unknown \(counts[.unknown] ?? 0)")
    }

    @Test func timesOneFullCheck() async {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let clock = ContinuousClock()
        let start = clock.now
        let sockets = await ListeningSockets.scan() ?? []
        let scanned = clock.now
        let runner = SystemSecurityCommandRunner()
        let open = Set(sockets.filter { !$0.isLoopback }.map(\.port))
        _ = MacSettingsReader.read(sources: SystemMacSettingsSources(runner: runner), openPorts: open)
        let read = clock.now
        let report = SecurityCheckup.run(runner: runner)
        let end = clock.now
        print("Full check: sockets \(scanned - start), settings \(read - scanned), checkup \(end - read) (\(report.items.count) items), total \(end - start)")
    }
}
