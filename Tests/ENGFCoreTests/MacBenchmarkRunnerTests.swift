import Foundation
import Testing
import os
@testable import ENGFCore

private final class RecordingRunner: SecurityCommandRunner, Sendable {
    let outputs: [String: (stdout: String, exitCode: Int32)]
    private let calls = OSAllocatedUnfairLock(initialState: [String]())

    init(_ outputs: [String: (stdout: String, exitCode: Int32)] = [:]) { self.outputs = outputs }

    static func key(_ executable: String, _ args: [String]) -> String { ([executable] + args).joined(separator: " ") }

    var called: [String] { calls.withLock { $0 } }

    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        let key = Self.key(executable, args)
        calls.withLock { $0.append(key) }
        return outputs[key] ?? ("", 1)
    }

    func runMergingStandardError(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) { run(executable, args) }
}

private struct FakeSources: MacBenchmarkSources {
    var files: [String: MacFileRead] = [:]
    var preferences: [String: MacPreferenceValue] = [:]
    var managed: [String: MacPreferenceValue] = [:]
    var attributes: [String: MacFileAttributes] = [:]
    var folders: [String: [String]] = [:]
    var isAppleSilicon = true
    var locationServicesEnabled: Bool? = true
    var now = Date(timeIntervalSince1970: 1_800_000_000)
    var recorder = RecordingRunner()
    var runner: any SecurityCommandRunner { recorder }

    func file(atPath path: String) -> MacFileRead { files[path] ?? .missing }
    func preference(_ key: String, domain: String, scope: MacPreferenceScope) -> MacPreferenceValue? { preferences["\(domain) \(key)"] }
    func managedPreference(_ key: String, domain: String) -> MacPreferenceValue? { managed["\(domain) \(key)"] }
    func attributes(atPath path: String) -> MacFileAttributes? { attributes[path] }
    func contentsOfDirectory(atPath path: String) -> [String]? { folders[path] }
}

private func plist(_ object: Any) -> MacFileRead {
    .data((try? PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)) ?? Data())
}

private func plistText(_ object: Any) -> String {
    String(decoding: (try? PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)) ?? Data(), as: UTF8.self)
}

private func probe(_ json: String) throws -> MacBenchmarkProbe { try JSONDecoder().decode(MacBenchmarkProbe.self, from: Data(json.utf8)) }

private func outcome(_ json: String, _ sources: FakeSources) throws -> MacBenchmarkState {
    MacBenchmarkRunner.evaluate(try probe(json), context: MacBenchmarkContext(sources: sources)).state
}

private func reader(_ name: String, _ argument: String? = nil, _ sources: FakeSources) -> MacBenchmarkOutcome {
    MacBenchmarkReaders.read(name, argument: argument, context: MacBenchmarkContext(sources: sources))
}

@Suite("MacBenchmark probes") struct MacBenchmarkProbeTests {
    @Test func preferencesAreJudgedByTheirTestAndWhatMissingMeans() throws {
        var sources = FakeSources()
        sources.preferences = ["d on": .bool(true), "d one": .number(1), "d idle": .number(1200), "d text": .string(" ")]
        sources.managed = ["m allowAirDrop": .bool(false)]
        #expect(try outcome(#"{"kind":"preference","scope":"user","domain":"d","key":"on","test":{"equals":true},"missing":"fail"}"#, sources) == .pass)
        #expect(try outcome(#"{"kind":"preference","scope":"user","domain":"d","key":"one","test":{"equals":true},"missing":"fail"}"#, sources) == .pass)
        #expect(try outcome(#"{"kind":"preference","scope":"user","domain":"d","key":"idle","test":{"atMost":900},"missing":"fail"}"#, sources) == .fail)
        #expect(try outcome(#"{"kind":"preference","scope":"user","domain":"d","key":"text","test":{"nonEmpty":true},"missing":"fail"}"#, sources) == .fail)
        #expect(try outcome(#"{"kind":"preference","scope":"user","domain":"d","key":"none","test":{"equals":2},"missing":"pass"}"#, sources) == .pass)
        #expect(try outcome(#"{"kind":"preference","scope":"user","domain":"d","key":"none","test":{"equals":2},"missing":"unreadable"}"#, sources) == .notReadable)
        #expect(try outcome(#"{"kind":"preference","scope":"user","domain":"d","key":"none","test":{"absent":true},"missing":"fail"}"#, sources) == .pass)
        #expect(try outcome(#"{"kind":"preference","scope":"user","domain":"d","key":"on","test":{"absent":true},"missing":"fail"}"#, sources) == .fail)
        #expect(try outcome(#"{"kind":"preference","scope":"managed","domain":"m","key":"allowAirDrop","test":{"equals":false},"missing":"fail"}"#, sources) == .pass)
        #expect(try outcome(#"{"kind":"preference","scope":"managed","domain":"d","key":"on","test":{"equals":true},"missing":"fail"}"#, sources) == .fail)
    }

    @Test func commandsPassOnTheirTextAndAreUnreadableWithoutAnAnswer() throws {
        let csrutil = RecordingRunner.key("/usr/bin/csrutil", ["status"])
        var sources = FakeSources(recorder: RecordingRunner([csrutil: ("System Integrity Protection status: enabled.\n", 0)]))
        let json = #"{"kind":"command","command":"csrutilStatus","contains":["status: enabled"],"lacks":[],"exits":[0]}"#
        #expect(try outcome(json, sources) == .pass)
        sources.recorder = RecordingRunner([csrutil: ("System Integrity Protection status: disabled.\n", 0)])
        #expect(try outcome(json, sources) == .fail)
        sources.recorder = RecordingRunner([csrutil: ("", SystemSecurityCommandRunner.timedOutExitCode)])
        let timedOut = MacBenchmarkRunner.evaluate(try probe(json), context: MacBenchmarkContext(sources: sources))
        #expect(timedOut.state == .notReadable && timedOut.observed == "The tool did not answer in time")
    }

    @Test func anyOfPassesOnOnePassAndAllOfFailsOnOneFail() throws {
        let sources = FakeSources(preferences: ["d yes": .bool(true), "d no": .bool(false)])
        let pass = #"{"kind":"preference","scope":"user","domain":"d","key":"yes","test":{"equals":true},"missing":"fail"}"#
        let fail = #"{"kind":"preference","scope":"user","domain":"d","key":"no","test":{"equals":true},"missing":"fail"}"#
        let unreadable = #"{"kind":"preference","scope":"user","domain":"d","key":"x","test":{"equals":true},"missing":"unreadable"}"#
        #expect(try outcome(#"{"kind":"anyOf","probes":[\#(fail),\#(pass)]}"#, sources) == .pass)
        #expect(try outcome(#"{"kind":"anyOf","probes":[\#(unreadable),\#(fail)]}"#, sources) == .fail)
        #expect(try outcome(#"{"kind":"anyOf","probes":[\#(unreadable),{"kind":"admin"}]}"#, sources) == .needsAdmin)
        #expect(try outcome(#"{"kind":"allOf","probes":[\#(pass),\#(unreadable)]}"#, sources) == .notReadable)
        #expect(try outcome(#"{"kind":"allOf","probes":[\#(pass),\#(fail),{"kind":"admin"}]}"#, sources) == .fail)
    }

    @Test func launchdAndFiles() throws {
        var sources = FakeSources()
        sources.files = [MacSettingsReader.launchdOverridesPath: plist(["com.openssh.sshd": true, "com.apple.smbd": false]), "/Users/Guest": .data(Data())]
        #expect(try outcome(#"{"kind":"launchd","label":"com.openssh.sshd","file":"ssh.plist"}"#, sources) == .pass)
        #expect(try outcome(#"{"kind":"launchd","label":"com.apple.smbd","file":"com.apple.smbd.plist"}"#, sources) == .fail)
        #expect(try outcome(#"{"kind":"files","paths":["/Users/Guest"],"expect":"absent"}"#, sources) == .fail)
        #expect(try outcome(#"{"kind":"files","paths":["/Library/Security/PolicyBanner.rtf"],"expect":"present"}"#, sources) == .fail)
    }
}

@Suite("MacBenchmark readers") struct MacBenchmarkReaderTests {
    @Test func screenLockDelay() {
        let key = RecordingRunner.key(MacSettingsReader.sysadminctl, ["-screenLock", "status"])
        func state(_ text: String) -> MacBenchmarkState {
            reader("screenLockDelay", "5", FakeSources(recorder: RecordingRunner([key: (text, 0)]))).state
        }
        #expect(state("2026-12-19 10:00:00.000 sysadminctl[1:2] screenLock delay is immediate\n") == .pass)
        #expect(state("2026-12-19 10:00:00.000 sysadminctl[1:2] screenLock delay is 5 seconds\n") == .pass)
        #expect(state("2026-12-19 10:00:00.000 sysadminctl[1:2] screenLock delay is 300 seconds\n") == .fail)
        #expect(state("2026-12-19 10:00:00.000 sysadminctl[1:2] screenLock is off\n") == .fail)
        #expect(state("unexpected\n") == .notReadable)
    }

    @Test func powerSettingsBySource() {
        let custom = "Battery Power:\n Sleep On\n powernap             1\n displaysleep         2\n womp                 0\n sleep                10\nAC Power:\n powernap 1\n displaysleep 10\n womp 1\n sleep 0\n"
        let sources = FakeSources(recorder: RecordingRunner([RecordingRunner.key("/usr/bin/pmset", ["-g", "custom"]): (custom, 0)]))
        #expect(reader("powerSettingOff", "womp", sources).state == .fail)
        #expect(reader("powerSettingOff", "womp", sources).observed == "On for AC Power")
        #expect(reader("sleepOnBattery", nil, sources).state == .pass)
        let desktop = FakeSources(recorder: RecordingRunner([RecordingRunner.key("/usr/bin/pmset", ["-g", "custom"]): ("AC Power:\n sleep 0\n womp 0\n", 0)]))
        #expect(reader("sleepOnBattery", nil, desktop).state == .notApplicable)
        #expect(reader("powerSettingOff", "womp", desktop).state == .pass)
    }

    @Test func passwordPolicyFromPwpolicy() {
        let policies = ["policyCategoryAuthentication": [["policyIdentifier": "lockout", "policyContent": "x",
                                                          "policyParameters": ["policyAttributeMaximumFailedAuthentications": 5]]],
                        "policyCategoryPasswordContent": [["policyIdentifier": "length", "policyContent": "policyAttributePassword matches '.{15,}+'"],
                                                          ["policyIdentifier": "fde", "policyContent": "policyAttributePassword matches '.{4,}+'"]]]
        let output = "Getting global account policies\n" + plistText(policies)
        let sources = FakeSources(recorder: RecordingRunner([RecordingRunner.key("/usr/bin/pwpolicy", ["-getaccountpolicies"]): (output, 0)]))
        #expect(reader("passwordPolicy", "maxFailedAttempts", sources).state == .pass)
        #expect(reader("passwordPolicy", "minimumLength", sources).state == .pass)
        #expect(reader("passwordPolicy", "history", sources).state == .fail)
        #expect(reader("passwordPolicy", "maximumAge", sources).observed == "Never has to be changed")
        let none = FakeSources(recorder: RecordingRunner([RecordingRunner.key("/usr/bin/pwpolicy", ["-getaccountpolicies"]): ("Getting global account policies\n", 0)]))
        #expect(reader("passwordPolicy", "minimumLength", none).state == .fail)
    }

    @Test func volumesEncryptedOnPhysicalDisksOnly() {
        let apfs = plistText(["Containers": [
            ["DesignatedPhysicalStore": "disk0s2", "Volumes": [["Roles": ["System"], "FileVault": true], ["Roles": ["Data"], "FileVault": true],
                                                             ["Roles": ["Preboot"], "FileVault": false]]],
            ["DesignatedPhysicalStore": "disk6s2", "Volumes": [["Roles": [String](), "FileVault": false, "Encryption": false]]],
            ["DesignatedPhysicalStore": "disk9s1", "Volumes": [["Roles": [String](), "FileVault": false, "Encryption": false]]],
        ]])
        let outputs = [
            RecordingRunner.key("/usr/sbin/diskutil", ["apfs", "list", "-plist"]): (apfs, Int32(0)),
            RecordingRunner.key("/usr/sbin/diskutil", ["list", "-plist", "internal", "physical"]): (plistText(["WholeDisks": ["disk0"], "AllDisksAndPartitions": [[String: Any]]()]), 0),
            RecordingRunner.key("/usr/sbin/diskutil", ["list", "-plist", "external", "physical"]): (plistText(["WholeDisks": ["disk6"], "AllDisksAndPartitions": [["Partitions": [["Content": "Apple_HFS"]]]]]), 0),
        ]
        let sources = FakeSources(recorder: RecordingRunner(outputs))
        #expect(reader("internalVolumesEncrypted", nil, sources).state == .pass)
        let external = reader("externalVolumesEncrypted", nil, sources)
        #expect(external.state == .fail && external.observed == "2 of 2 not encrypted")
    }

    @Test func filesAndFolders() {
        var sources = FakeSources()
        sources.folders = ["/Users": ["Shared", ".localized", "a", "b"], "/Applications": ["One.app", "Two.app", "notes.txt"]]
        sources.attributes = ["/Users/a": MacFileAttributes(owner: 501, group: 20, permissions: 0o700),
                              "/Users/b": MacFileAttributes(owner: 502, group: 20, permissions: 0o755),
                              "/Applications/One.app": MacFileAttributes(owner: 0, group: 80, permissions: 0o775),
                              "/Applications/Two.app": MacFileAttributes(owner: 501, group: 80, permissions: 0o777)]
        #expect(reader("homeFoldersPrivate", nil, sources).observed == "1 of 2 open to other users")
        #expect(reader("applicationsNotWorldWritable", nil, sources).state == .fail)
        sources.files["/etc/asl/com.apple.install"] = .data(Data("* file /var/log/install.log rotate=seq compress file_max=50M all_max=150M\n".utf8))
        #expect(reader("installLogRetention", "365", sources).state == .fail)
        sources.files["/etc/asl/com.apple.install"] = .data(Data("* file /var/log/install.log rotate=utc compress file_max=50M ttl=365\n".utf8))
        #expect(reader("installLogRetention", "365", sources).state == .pass)
    }

    @Test func auditFilesProtected() {
        var sources = FakeSources()
        sources.attributes = ["/etc/security/audit_control": MacFileAttributes(owner: 0, group: 0, permissions: 0o400),
                              "/var/audit": MacFileAttributes(owner: 0, group: 0, permissions: 0o700)]
        #expect(reader("auditFilesProtected", nil, sources).state == .needsAdmin)
        sources.attributes["/var/audit"] = MacFileAttributes(owner: 0, group: 0, permissions: 0o755)
        #expect(reader("auditFilesProtected", nil, sources).state == .fail)
    }

    @Test func softwareUpdateAge() {
        var sources = FakeSources()
        sources.files["/Library/Preferences/com.apple.SoftwareUpdate.plist"] = plist(["LastFullSuccessfulDate": sources.now.addingTimeInterval(-10 * 86_400)])
        #expect(reader("softwareUpdateCurrent", "30", sources).state == .pass)
        sources.files["/Library/Preferences/com.apple.SoftwareUpdate.plist"] = plist(["LastFullSuccessfulDate": sources.now.addingTimeInterval(-40 * 86_400)])
        #expect(reader("softwareUpdateCurrent", "30", sources).observed == "Last checked and installed 40 days ago")
    }

    @Test func sessionUnlockFollowsTheNamedRule() {
        let read = { (name: String) in RecordingRunner.key("/usr/bin/security", ["-q", "authorizationdb", "read", name]) }
        let screensaver = plistText(["class": "rule", "rule": ["use-login-window-ui"]])
        var sources = FakeSources(recorder: RecordingRunner([read("system.login.screensaver"): (screensaver, 0), read("use-login-window-ui"): (plistText(["class": "user"]), 0)]))
        #expect(reader("sessionUnlockOwnerOnly", nil, sources).state == .fail)
        sources.recorder = RecordingRunner([read("system.login.screensaver"): (plistText(["class": "rule", "rule": ["authenticate-session-owner"]]), 0)])
        #expect(reader("sessionUnlockOwnerOnly", nil, sources).state == .pass)
        sources.recorder = RecordingRunner([read("system.login.screensaver"): (plistText(["rule": ["x; rm -rf /"]]), 0)])
        #expect(reader("sessionUnlockOwnerOnly", nil, sources).state == .fail)
        #expect(!sources.recorder.called.contains { $0.contains("rm") })
    }
}

@Suite("MacBenchmark run and score") struct MacBenchmarkRunTests {
    @Test(arguments: [15, 26, 27]) func runsTheWholeCatalogueReadingOnly(os: Int) throws {
        let catalog = try MacBenchmarkCatalogTests.bundled()
        let sources = FakeSources()
        let report = try #require(MacBenchmarkRunner.run(catalog, macOS: os, sources: sources))
        #expect(report.results.count == report.checks.count)
        #expect(report.checks.filter(\.isManual).allSatisfy { report.state(of: $0) == ($0.hardware == .intel ? .notApplicable : .manual) })
        let allowed: Set<String> = Set(MacBenchmarkCommand.allCases.map(\.executable)).union([
            "/bin/launchctl", "/usr/bin/pmset", "/usr/bin/pwpolicy", "/usr/bin/security", "/usr/bin/dscl", "/usr/sbin/nvram", "/sbin/mount",
            "/usr/sbin/diskutil", MacSettingsReader.sysadminctl, MacSettingsReader.cupsctl, SecurityCheckCommands.socketfilterfw, MacSettingsReader.sshd,
        ])
        let called = sources.recorder.called
        #expect(Set(called.map { String($0.split(separator: " ")[0]) }).isSubset(of: allowed))
        for words in ["sudo", "write", "-set", "enable", "disable", "delete", "load", "kickstart", "osascript", "/bin/sh"] {
            #expect(!called.contains { $0.split(separator: " ").dropFirst().contains(Substring(words)) || $0.hasPrefix(words) }, "\(words)")
        }
        #expect(Set(called).count == called.count)
    }

    @Test func everyReaderInTheCatalogueExists() throws {
        func readers(_ probe: MacBenchmarkProbe) -> [String] {
            switch probe {
            case .reader(let name, _): [name]
            case .anyOf(let probes), .allOf(let probes): probes.flatMap(readers)
            default: []
            }
        }
        let names = Set(try MacBenchmarkCatalogTests.bundled().checks.flatMap { $0.probes.flatMap(readers) })
        #expect(names.isSubset(of: Set(MacBenchmarkReaders.all.keys)))
        #expect(MacBenchmarkReaders.read("noSuchReader", argument: nil, context: MacBenchmarkContext(sources: FakeSources())).state == .notReadable)
    }

    @Test func hardwareDecidesWhatApplies() throws {
        let catalog = try MacBenchmarkCatalogTests.bundled()
        var sources = FakeSources()
        sources.isAppleSilicon = false
        let report = try #require(MacBenchmarkRunner.run(catalog, macOS: 26, sources: sources))
        let dictation = try #require(report.checks.first { $0.id == "dictation-on-device" })
        #expect(report.state(of: dictation) == .notApplicable)
        let nap = try #require(report.checks.first { $0.id == "power-nap" })
        #expect(report.state(of: nap) != .notApplicable)
        let standby = try #require(report.checks.first { $0.id == "manual-standby-intel" })
        #expect(report.state(of: standby) == .manual)
        sources.isAppleSilicon = true
        let silicon = try #require(MacBenchmarkRunner.run(catalog, macOS: 26, sources: sources))
        #expect(silicon.state(of: standby) == .notApplicable)
    }

    @Test func screenSaverSetToNeverFails() throws {
        let check = try #require(try MacBenchmarkCatalogTests.bundled().checks.first { $0.id == "screen-saver-time" })
        for (seconds, state) in [(0, MacBenchmarkState.fail), (600, .pass), (1_200, .fail)] {
            var sources = FakeSources()
            sources.preferences["com.apple.screensaver idleTime"] = .number(seconds)
            #expect(MacBenchmarkRunner.evaluate(check, context: MacBenchmarkContext(sources: sources)).state == state, "\(seconds)")
        }
    }

    @Test func scoreCountsOnlyWhatWasRead() {
        let score = MacBenchmarkScore(states: [.pass, .pass, .fail, .needsAdmin, .notReadable, .notApplicable, .manual, .pass])
        #expect(score.passed == 3 && score.failed == 1 && score.checked == 4)
        #expect(score.unreadable == 2 && score.notApplicable == 1 && score.manual == 1)
        #expect(score.percent == 75)
        #expect(MacBenchmarkScore(states: [.pass, .fail, .fail]).percent == 33)
        #expect(MacBenchmarkScore(states: [.needsAdmin, .manual]).percent == nil)
    }

    @Test func levelOneLeavesOutLevelTwo() throws {
        let benchmark = MacBenchmarkCatalog.Benchmark(os: 27, name: "Test", version: "1")
        func check(_ id: String, level: Int) throws -> MacBenchmarkCheck {
            try JSONDecoder().decode(MacBenchmarkCheck.self, from: Data("""
            {"id":"\(id)","title":"t","description":"d","recommended":"r","why":"w","change":"c","rules":["x"],
             "references":{"27":{"cis":"1.\(level)","level":\(level)}},"probes":[{"kind":"admin"}]}
            """.utf8))
        }
        let checks = [try check("a", level: 1), try check("b", level: 2)]
        let report = MacBenchmarkReport(benchmark: benchmark, checks: checks,
                                        results: ["a": MacBenchmarkResult(checkID: "a", state: .pass), "b": MacBenchmarkResult(checkID: "b", state: .fail)],
                                        checkedAt: Date())
        #expect(report.score(.one).percent == 100)
        #expect(report.score(.two).percent == 50)
    }
}

@Suite("MacBenchmark live") struct MacBenchmarkLiveTests {
    @Test func timesOneRun() throws {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let catalog = try MacBenchmarkCatalogTests.bundled()
        let major = ProcessInfo.processInfo.operatingSystemVersion.majorVersion
        let clock = ContinuousClock()
        var report: MacBenchmarkReport?
        let elapsed = clock.measure { report = MacBenchmarkRunner.run(catalog, macOS: major, sources: SystemMacBenchmarkSources()) }
        let run = try #require(report)
        let counts = Dictionary(grouping: run.checks.map(run.state(of:)), by: \.self).mapValues(\.count)
        let one = run.score(.one), two = run.score(.two)
        print("Mac Benchmark macOS \(run.benchmark.os): \(elapsed), " + MacBenchmarkState.allCases.map { "\($0.rawValue) \(counts[$0] ?? 0)" }.joined(separator: ", "))
        print("Level 1: \(one.passed)/\(one.checked) (\(one.percent ?? 0)%), unreadable \(one.unreadable); Level 1 and 2: \(two.passed)/\(two.checked) (\(two.percent ?? 0)%), unreadable \(two.unreadable)")
        #expect(elapsed < .seconds(30))
    }
}
