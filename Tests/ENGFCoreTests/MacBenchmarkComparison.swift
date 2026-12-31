import Foundation
import Testing
@testable import ENGFCore

private struct MadeUpMac: MacBenchmarkSources, SecurityCommandRunner {
    var outputs: [String: (stdout: String, exitCode: Int32)] = [:]
    var files: [String: String] = [:]
    var preferences: [String: MacPreferenceValue] = [:]
    var attributes: [String: MacFileAttributes] = [:]
    var folders: [String: [String]] = [:]
    var isAppleSilicon = true
    var locationServicesEnabled: Bool? { nil }
    var now: Date { Date(timeIntervalSince1970: 1_800_000_000) }
    var runner: any SecurityCommandRunner { self }

    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) { outputs[([executable] + args).joined(separator: " ")] ?? ("", 1) }
    func runMergingStandardError(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) { run(executable, args) }
    func file(atPath path: String) -> MacFileRead { files[path].map { .data(Data($0.utf8)) } ?? .missing }
    func preference(_ key: String, domain: String, scope: MacPreferenceScope) -> MacPreferenceValue? { preferences[key] }
    func managedPreference(_ key: String, domain: String) -> MacPreferenceValue? { preferences[key] }
    func attributes(atPath path: String) -> MacFileAttributes? { attributes[path] }
    func contentsOfDirectory(atPath path: String) -> [String]? { folders[path] }
}

private struct MacMaker {
    var random: SeededGenerator

    static let lines: [String: [String]] = [
        "/usr/bin/pmset -g custom": ["Battery Power:", "AC Power:", " Sleep On", " powernap             1", " womp 0", " womp                 1", " displaysleep 2", " displaysleep 0",
                                     " displaysleep 10", " sleep 0", " sleep 1", " sleep 10", " sleep 15", " sleep 16", " womp +1", " womp -1", " sleep 1x", "UPS Power:"],
        "\(MacSettingsReader.sysadminctl) -screenLock status": ["2026-12-19 10:00:00.000 sysadminctl[1:2] screenLock delay is immediate", "x[1:2] screenLock is off",
                                                                "x[1:2] screenLock delay is 5 seconds", "screenLock delay is 300 seconds", "screenLock delay is  seconds", "screenLock delay is 5 minutes"],
        "/usr/bin/dscl . -list /Users hint": ["_a", "b   the dog", "c \t", "d\u{a0}cat", "", "e"],
        "/usr/bin/dscl /Local/Default read /Users/root AuthenticationAuthority": ["No such key: AuthenticationAuthority", "AuthenticationAuthority: ;x;", "", "other"],
        "/usr/sbin/nvram boot-args": ["nvram: Error getting variable - 'boot-args': (iokit/common) data was not found", "boot-args\t-v", "boot-args amfi_get_out_of_my_way=1",
                                      "boot-args amfi_get_out_of_my_way=0x1", "amfi_get_out_of_my_way=0"],
        "/sbin/mount": ["/dev/disk3s1s1 on / (apfs, sealed, local, read-only)", "/dev/disk3s1 on / (apfs, local)", "/dev/disk3s5 on /System/Volumes/Data (apfs, sealed)", "x on / ("],
        "/usr/bin/fdesetup status": ["FileVault is On.", "tool[1:2] FileVault is Off.", "  ", "a] b] c", "Error"],
        "/etc/ntp.conf": ["server time.example.org", "  server   a.example iburst", "server ", "# server x", "servers y", "server\tz"],
        "/etc/asl/com.apple.install": ["* file /var/log/install.log rotate=utc compress file_max=50M ttl=365", "* file /var/log/install.log ttl=30", "* file install.log all_max=150M ttl=400",
                                       "# install.log ttl=900", "* file other.log ttl=900", "* install.log ttl=x", "* install.log"],
        "content": ["policyAttributePassword matches '.{15,}+'", "policyAttributePassword matches '.{4,}+'", "policyAttributePassword matches '.{20}'", "x policyAttributePassword matches '.{,9}'",
                    "policyAttributePassword matches '.{99999999999999999999,}'"],
    ]

    mutating func chance(_ percent: Int) -> Bool { Int.random(in: 0..<100, using: &random) < percent }
    mutating func pick<T>(_ values: [T]) -> T { values.randomElement(using: &random)! }

    mutating func text(_ name: String) -> String {
        let all = Self.lines[name]!
        var lines = (0..<Int.random(in: 0...(all.count), using: &random)).map { _ in pick(all) }
        for index in lines.indices where chance(8) {
            switch Int.random(in: 0..<5, using: &random) {
            case 0: lines[index] = lines[index].uppercased()
            case 1: lines[index] = "\t " + lines[index] + " \u{a0}"
            case 2: lines[index] = String(lines[index].dropLast(Int.random(in: 1...6, using: &random)))
            case 3: lines[index] += pick(Self.lines.values.flatMap { $0 }.sorted())
            default: lines[index] = lines[index].replacingOccurrences(of: " ", with: pick(["", "  ", "_", "\t", "é", "\u{fffd}"]))
            }
        }
        return lines.joined(separator: pick(["\n", "\n", "\n\n"])) + pick(["", "\n"])
    }

    mutating func rights() -> MacFileAttributes {
        MacFileAttributes(owner: chance(80) ? 0 : 501, group: chance(80) ? 0 : 20, permissions: pick([0o400, 0o440, 0o700, 0o711, 0o755, 0o777, 0o600, 0o1700, 0o775, 0o100_400]),
                          hasAccessList: chance(10))
    }

    mutating func plist(_ object: Any) -> String {
        String(decoding: try! PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0), as: UTF8.self)
    }

    mutating func containers() -> [String: Any] {
        ["Containers": (0..<Int.random(in: 0...3, using: &random)).map { _ in
            var container: [String: Any] = ["Volumes": (0..<Int.random(in: 0...3, using: &random)).map { _ in
                ["Roles": pick([[], ["System"], ["Data"], ["Preboot"], ["VM", "Data"]]), "FileVault": chance(50), "Encryption": chance(30)] as [String: Any]
            }]
            if chance(90) { container["DesignatedPhysicalStore"] = pick(["disk0s2", "disk1s1", "disk10s1", "disk0", "disk", "xdisk0s1"]) }
            return container
        }]
    }

    mutating func disks() -> [String: Any] {
        ["WholeDisks": ["disk0", "disk1", "disk10"].filter { _ in chance(50) },
         "AllDisksAndPartitions": (0..<Int.random(in: 0...2, using: &random)).map { _ in ["Partitions": [["Content": pick(["Apple_HFS", "Apple_APFS"])]]] as [String: Any] }]
    }

    mutating func mac() -> MadeUpMac {
        var mac = MadeUpMac(isAppleSilicon: chance(50))
        for name in Self.lines.keys.sorted() {
            let text = text(name), exit: Int32 = chance(80) ? 0 : pick([1, 113, SystemSecurityCommandRunner.timedOutExitCode])
            if name.hasPrefix("/etc") { if chance(90) { mac.files[name] = text } } else { mac.outputs[name] = (text, exit) }
        }
        if chance(80) { mac.files["/etc/security/audit_control"] = "" }
        for job in MacBenchmarkReaders.launchdJobs.sorted() { mac.outputs["/bin/launchctl print system/\(job)"] = ("", pick([0, 113, 1, -2])) }
        var parameters: [String: Int] = [:]
        for (key, values) in [("policyAttributeMaximumFailedAuthentications", [4, 5, 6]), ("policyAttributeExpiresEveryNDays", [90, 365, 366]),
                              ("policyAttributePasswordHistoryDepth", [5, 23, 24])] where chance(70) { parameters[key] = pick(values) }
        let policies = ["a": [["policyParameters": parameters]], "b": (0..<2).map { _ in ["policyContent": pick(Self.lines["content"]!)] }] as [String: Any]
        mac.outputs["/usr/bin/pwpolicy -getaccountpolicies"] = ("Getting global account policies\n" + (chance(90) ? plist(policies) : ""), 0)
        mac.outputs["/usr/sbin/diskutil apfs list -plist"] = (plist(containers()), 0)
        for place in ["internal", "external"] { mac.outputs["/usr/sbin/diskutil list -plist \(place) physical"] = (plist(disks()), 0) }
        for key in ["a", "b", "c"] where chance(85) {
            mac.preferences[key] = pick([.bool(true), .bool(false), .number(0), .number(1), .number(-7), .number(900), .string(""), .string(" \n"), .string("x"), .string("é"), .other])
        }
        for (folder, names) in [("/Users", ["Shared", ".x", "a", "b", "Guest"]), ("/Applications", ["A.app", "B.APP", "c.txt"]), ("/var/audit", ["1", "2"])] where chance(85) {
            mac.folders[folder] = names
            for name in names where chance(90) { mac.attributes["\(folder)/\(name)"] = rights() }
        }
        if chance(90) { mac.attributes["/etc/security/audit_control"] = chance(80) ? MacFileAttributes(owner: 0, group: 0, permissions: 0o400) : rights() }
        if chance(90) { mac.attributes["/var/audit"] = chance(80) ? MacFileAttributes(owner: 0, group: 0, permissions: 0o700) : rights() }
        return mac
    }

    mutating func probe(_ depth: Int = 0) -> MacBenchmarkProbe {
        switch Int.random(in: 0..<(depth < 2 ? 5 : 3), using: &random) {
        case 0:
            let test: MacBenchmarkTest = pick([.equals(.bool(true)), .equals(.bool(false)), .equals(.int(1)), .equals(.int(900)), .equals(.string("x")), .equals(.string("é")),
                                               .atMost(900), .atLeast(1), .nonEmpty, .absent])
            return .preference(scope: pick([.user, .managed]), domain: "d", key: pick(["a", "b", "c"]), test: test, missing: pick([.pass, .fail, .unreadable]))
        case 1: return .command(.fdesetupStatus, contains: pick([[], ["filevault is on"], ["is", "filevault"]]), lacks: pick([[], ["error"], ["off"]]), exits: pick([[0], [0, 1]]))
        case 2: return .admin
        case 3: return .anyOf((0..<Int.random(in: 0...3, using: &random)).map { _ in probe(depth + 1) })
        default: return .allOf((0..<Int.random(in: 0...3, using: &random)).map { _ in probe(depth + 1) })
        }
    }
}

@Suite("MacBenchmark comparison") struct MacBenchmarkComparison {
    static let readers: [(String, String?)] = [
        ("timeServerSet", nil), ("launchdJobLoaded", "com.apple.timed"), ("launchdJobLoaded", "x"), ("sleepOnBattery", nil), ("powerSettingOff", "womp"), ("powerSettingOff", "powernap"),
        ("powerSettingOff", nil), ("screenLockDelay", "5"), ("screenLockDelay", nil), ("passwordHintsRemoved", nil), ("securityAuditingOn", nil), ("installLogRetention", "365"),
        ("auditFilesProtected", nil), ("homeFoldersPrivate", nil), ("fileIntegrityOn", nil), ("systemVolumeSealed", nil), ("applicationsNotWorldWritable", nil), ("rootDisabled", nil),
        ("passwordPolicy", "maxFailedAttempts"), ("passwordPolicy", "minimumLength"), ("passwordPolicy", "maximumAge"), ("passwordPolicy", "history"), ("passwordPolicy", "x"),
        ("internalVolumesEncrypted", nil), ("externalVolumesEncrypted", nil),
    ]

    @Test func theLibraryFindsWhatSwiftFound() {
        var maker = MacMaker(random: SeededGenerator(47))
        var states: [String: Set<MacBenchmarkState>] = [:]
        for _ in 0..<1_500 {
            let context = MacBenchmarkContext(sources: maker.mac())
            for (name, argument) in Self.readers {
                let new = MacBenchmarkReaders.read(name, argument: argument, context: context), old = ReferenceMacBenchmarkReaders.read(name, argument: argument, context: context)
                #expect(new.state == old.state && new.observed == old.observed, "\(name) \(argument ?? ""): \(new) \(old)")
                states[name, default: []].insert(old.state)
            }
            for _ in 0..<5 {
                let probe = maker.probe()
                let new = MacBenchmarkRunner.evaluate(probe, context: context), old = ReferenceMacBenchmarkRunner.evaluate(probe, context: context)
                #expect(new.state == old.state && new.observed == old.observed, "\(probe): \(new) \(old)")
            }
            let found = (0..<Int.random(in: 0...9, using: &maker.random)).map { _ in maker.pick(MacBenchmarkState.allCases) }
            let score = MacBenchmarkScore(states: found), passed = found.count { $0 == .pass }, failed = found.count { $0 == .fail }
            #expect(score.passed == passed && score.failed == failed && score.unreadable == found.count { $0 == .needsAdmin || $0 == .notReadable })
            #expect(score.percent == (passed + failed == 0 ? nil : passed * 100 / (passed + failed)))
        }
        for (name, found) in states { #expect(found.isSuperset(of: [.pass, .fail]), "\(name)") }
    }
}
