import Foundation
import Testing
@testable import ENGFCore

private struct MacOutputs {
    var random: SeededGenerator

    mutating func chance(_ percent: Int) -> Bool { Int.random(in: 0..<100, using: &random) < percent }

    static let texts: [String: [String]] = [
        "csrutil": ["System Integrity Protection status: enabled.", "System Integrity Protection status: disabled.",
                    "System Integrity Protection status: unknown (Custom Configuration).", "", "Configuration:", "\tApple Internal: disabled",
                    "\tKext Signing: enabled", "\tFilesystem Protections: disabled", "\tFilesystem Protections: enabled",
                    "This is an unsupported configuration, likely to break in the future and leave your machine in an unknown state."],
        "fdesetup": ["FileVault is On.", "FileVault is Off.", "Decryption in progress: Percent completed = 12", "Deferred enablement appears to be active for user 'a'.", ""],
        "spctl": ["assessments enabled", "assessments disabled", "developer id enabled", ""],
        "defaults": ["{", "    AutomaticCheckEnabled = 1;", "    AutomaticCheckEnabled = 0;", "    AutomaticDownload = 1;", "    AutomaticDownload = YES;",
                     "    AutomaticallyInstallMacOSUpdates = 1;", "    AutomaticallyInstallMacOSUpdates = \"1\";", "    CriticalUpdateInstall = 1;",
                     "    CriticalUpdateInstall = true;", "    CriticalUpdateInstall = 0 ;", "    LastResultCode = 2;", "    RecommendedUpdates =     (", "    );", "}"],
        "ports": ["Hardware Port: Ethernet", "Device: en1", "Hardware Port: Wi-Fi", "Device: en0", "Device:", "Ethernet Address: 02:00:00:00:00:01",
                  "Hardware Port: AirPort", "VLAN Configurations", "==================="],
        "ipconfig": ["<dictionary> {", "  InterfaceType : WiFi", "  SSID : <redacted>", "  SSID : Home é : 5G", "  SSID : ", "  Security : FT_SAE", "  Security : WPA2_PSK",
                     "  Security : NONE", "  Security : ", "  Security : WEP", "  Security : Channel 6", "  BSSID : <redacted>", "}"],
        "airport": ["Current Wi-Fi Network: Home", "Current Wi-Fi Network: <redacted>", "Current Wi-Fi Network: ", "You are not associated with an AirPort network.",
                    "  Current Wi-Fi Network: Sieć domowa  "],
        "profiler": ["Wi-Fi:", "          Current Network Information:", "            <redacted>:", "              Security: WPA2 Personal", "              Security: None",
                     "              Security: WPA3/WPA2 Personal", "              Security: OWE", "              Security: Enhanced Open", "              Channel: 6 (2GHz, 20MHz)",
                     "              Security:", "          Other Local Wi-Fi Networks:", "              Security: WEP", "              Security: WPA Enterprise"],
        "firewall": ["Firewall is enabled. (State = 1)", "Firewall is disabled. (State = 0)", "Firewall is blocking all. (State = 2)", "(State = 3)"],
        "stealth": ["Firewall stealth mode is on", "Firewall stealth mode is off"],
        "block": ["Firewall has block all state set to disabled.", "Firewall has block all state set to enabled."],
        "signed": ["Automatically allow built-in signed software ENABLED.", "Automatically allow downloaded signed software ENABLED.",
                   "Automatically allow downloaded signed software DISABLED."],
        "cupsctl": ["_debug_logging=0", "_share_printers=0", "_share_printers=1", "_share_printers = 1", "_share_printers=", "=_share_printers=1", "_share_printers==1", "_remote_any=0"],
        "smb": ["2026-12-19 10:00:00.000 sysadminctl[1:2] SMB guest access disabled.", "2026-12-19 10:00:00.000 sysadminctl[1:2] SMB guest access enabled."],
        "sshd": ["port 22", "PermitRootLogin prohibit-password", "permitrootlogin no", "permitrootlogin yes", "permitrootlogin without-password", "PasswordAuthentication yes",
                 "passwordauthentication no", "kbdinteractiveauthentication yes", "kbdinteractiveauthentication no", " passwordauthentication  no", "passwordauthentication",
                 "passwordauthentication ", "permitrootlogin  ", "hostkey /etc/ssh/ssh_host_rsa_key"],
        "remote": ["enabled", "disabled", "\u{a0}Enabled\u{2028}", "maybe", ""],
        "exports": ["# comment", "", "   ", "/Users/Shared -ro", " # /a", "\u{3000}"],
        "airdrop": ["Off", "Everyone", "Contacts Only", "everyone", ""],
    ]

    mutating func output(_ tool: String) -> String {
        let all = Self.texts[tool]!
        var lines = (0..<(chance(40) ? 1 : Int.random(in: 0...(all.count + 2), using: &random))).map { _ in all.randomElement(using: &random)! }
        if chance(30) { lines = all }
        for index in lines.indices where chance(12) {
            switch Int.random(in: 0..<7, using: &random) {
            case 0: lines[index] = lines[index].uppercased()
            case 1: lines[index] = lines[index].lowercased()
            case 2: lines[index] = "\t\u{a0} " + lines[index] + " \u{200b}"
            case 3: lines[index] = String(lines[index].dropLast(Int.random(in: 1...6, using: &random)))
            case 4: lines[index] += Self.texts.values.flatMap { $0 }.sorted().randomElement(using: &random)!
            case 5: lines[index] = lines[index].replacingOccurrences(of: " ", with: ["", "  ", "_", "\t", "İ", "\u{fffd}"].randomElement(using: &random)!)
            default: lines[index] = String(lines[index].shuffled(using: &random))
            }
        }
        return lines.joined(separator: "\n") + (chance(50) ? "\n" : "")
    }

    mutating func result(_ tool: String) -> (stdout: String, exitCode: Int32) {
        chance(12) ? (chance(50) ? output(tool) : "", [1, -1, -2, -3].randomElement(using: &random)!) : (output(tool), 0)
    }
}

private final class PreparedRunner: SecurityCommandRunner, @unchecked Sendable {
    let results: [String: (stdout: String, exitCode: Int32)]
    private(set) var calls: [String] = []

    init(_ results: [String: (stdout: String, exitCode: Int32)]) { self.results = results }

    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        let call = ([executable] + args).joined(separator: " ")
        calls.append(call)
        return results[executable == SecurityCheckCommands.ipconfig ? executable : args.count == 2 && args[0] == "-getairportnetwork" ? args[0] : call] ?? ("", 1)
    }
}

private struct PreparedSources: MacSettingsSources {
    let prepared: PreparedRunner
    let files: [String: MacFileRead]
    let mode: String
    var runner: any SecurityCommandRunner { prepared }

    func file(atPath path: String) -> MacFileRead { files[path] ?? .missing }
    func preference(_ key: String, domain: String, scope: MacPreferenceScope) -> MacPreferenceValue? { key == "DiscoverableMode" ? .string(mode) : nil }
}

@Suite struct MacOutputDifferentialTests {
    private static let rounds = 6_000

    @Test func theCheckupSaysWhatItSaid() {
        var outputs = MacOutputs(random: SeededGenerator(11)), seen: [String: Int] = [:]
        for _ in 0..<Self.rounds {
            let results = [
                "\(SecurityCheckCommands.csrutil) status": outputs.result("csrutil"),
                "\(SecurityCheckCommands.fdesetup) status": outputs.result("fdesetup"),
                "\(SecurityCheckCommands.spctl) --status": outputs.result("spctl"),
                "\(SecurityCheckCommands.defaults) read \(SecurityCheckCommands.softwareUpdateDomain)": outputs.result("defaults"),
                "\(SecurityCheckCommands.networksetup) -listallhardwareports": outputs.result("ports"),
                SecurityCheckCommands.ipconfig: outputs.result("ipconfig"),
                "-getairportnetwork": outputs.result("airport"),
                "\(SecurityCheckCommands.systemProfiler) SPAirPortDataType": outputs.result("profiler"),
            ]
            let new = PreparedRunner(results), old = PreparedRunner(results)
            let items = SecurityCheckup.run(runner: new).items, expected = ReferenceSecurityCheckup.run(runner: old).items
            guard items == expected, new.calls == old.calls else {
                Issue.record("\(results)\nnew \(items)\nold \(expected)")
                return
            }
            for item in items { seen["\(item.id) \(item.status.rawValue) \(item.severity.rawValue)", default: 0] += 1 }
            seen["asked profiler", default: 0] += new.calls.contains { $0.hasSuffix("SPAirPortDataType") } ? 1 : 0
        }
        let all = ["sip pass info", "sip fail critical", "sip warn high", "sip warn medium", "sip skipped info", "filevault pass info", "filevault fail high",
                   "filevault warn medium", "gatekeeper pass info", "gatekeeper fail high", "gatekeeper warn medium", "updates pass info", "updates warn low",
                   "updates warn medium", "wifi pass info", "wifi fail high", "wifi warn medium", "wifi skipped info", "asked profiler"]
        for each in all { #expect(seen[each, default: 0] >= 40, "\(each): \(seen[each, default: 0])") }
    }

    @Test func theSettingsReadAsTheyDid() throws {
        var outputs = MacOutputs(random: SeededGenerator(12)), seen: [String: Set<String>] = [:]
        let firewall = SecurityCheckCommands.socketfilterfw
        for _ in 0..<Self.rounds {
            let results = [
                "\(firewall) --getglobalstate": outputs.result("firewall"), "\(firewall) --getstealthmode": outputs.result("stealth"),
                "\(firewall) --getblockall": outputs.result("block"), "\(firewall) --getallowsigned": outputs.result("signed"),
                "\(MacSettingsReader.cupsctl)": outputs.result("cupsctl"), "\(MacSettingsReader.sshd) -G": outputs.result("sshd"),
                "\(MacSettingsReader.sysadminctl) -smbGuestAccess status": outputs.result("smb"),
            ]
            let sources = PreparedSources(prepared: PreparedRunner(results), files: [
                MacSettingsReader.remoteManagementPath: .data(Data(outputs.output("remote").utf8)),
                MacSettingsReader.exportsPath: .data(Data(outputs.output("exports").utf8)),
            ], mode: outputs.output("airdrop"))
            let new = MacSettingsReader.read(sources: sources, openPorts: [22, 445]), old = ReferenceMacSettingsReader.read(sources: sources, openPorts: [22, 445])
            guard new == old else {
                Issue.record("\(results)\n\(sources.files)\nnew \(new)\nold \(old)")
                return
            }
            for child in Mirror(reflecting: new).children { seen[child.label ?? "", default: []].insert("\(child.value)") }
        }
        for name in ["firewall", "stealthMode", "blockAllIncoming", "allowsSignedDownloads", "printerSharing", "remoteManagement", "smbGuestAccess", "sshPasswordLogin", "sshRootLogin"] {
            #expect(seen[name]?.count == 3, "\(name)")
        }
        for name in ["airDrop", "airDropEveryone", "nfsExports", "sshRootLoginKeysOnly"] { #expect(seen[name]?.count == 2, "\(name)") }
    }

    @Test func exportsWithLineEndsOfWindowsAreFound() {
        let sources = PreparedSources(prepared: PreparedRunner([:]), files: [MacSettingsReader.exportsPath: .data(Data("# mine\r\n/Users/Shared -ro\r\n".utf8))], mode: "Off")
        #expect(MacSettingsReader.read(sources: sources).nfsExports == .on)
        #expect(ReferenceMacSettingsReader.read(sources: sources).nfsExports == .off)
    }
}
