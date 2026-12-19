
import Foundation
import Testing
@testable import ENGFCore


private final class FakeCommandRunner: SecurityCommandRunner, @unchecked Sendable {
    var responses: [String: (stdout: String, exitCode: Int32)] = [:]
    var fallback: (stdout: String, exitCode: Int32) = ("", 0)
    private(set) var calls: [[String]] = []

    static func key(_ executable: String, _ args: [String]) -> String {
        ([executable] + args).joined(separator: "\u{1}")
    }

    func stub(_ executable: String, _ args: [String], _ stdout: String, exitCode: Int32 = 0) {
        responses[Self.key(executable, args)] = (stdout, exitCode)
    }

    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        calls.append([executable] + args)
        return responses[Self.key(executable, args)] ?? fallback
    }

    func called(_ executable: String) -> Bool {
        calls.contains { $0.first == executable }
    }

    func calledWith(_ args: [String]) -> Bool {
        calls.contains { $0 == args }
    }
}

private func probeItem(_ status: Status, severity: Severity = .info) -> SecurityCheckItem {
    SecurityCheckItem(id: "probe", title: "probe", category: .system,
                      severity: severity, status: status, detail: "")
}


@Suite("SecurityCheckup SIP")
struct SecurityCheckupSIPTests {
    @Test("SIP enabled passes")
    func sipEnabledPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"],
                    "System Integrity Protection status: enabled.")
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.id == "sip")
        #expect(item.status == .pass)
        #expect(item.severity == .info)
        #expect(item.category == .system)
    }

    @Test("SIP disabled fails critically")
    func sipDisabledFails() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"],
                    "System Integrity Protection status: disabled.")
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.status == .fail)
        #expect(item.severity == .critical)
        #expect(item.fix != nil)
    }

    @Test("SIP malformed output warns instead of crashing")
    func sipMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"], "??? garbage ???")
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.status == .warn)
        #expect(item.severity == .medium)
    }

    @Test("SIP command failure is skipped")
    func sipFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"], "", exitCode: 1)
        let item = SecurityCheckup.sipStatus(runner: runner)
        #expect(item.status == .skipped)
        #expect(item.severity == .info)
    }
}


@Suite("SecurityCheckup FileVault")
struct SecurityCheckupFileVaultTests {
    @Test("FileVault on passes")
    func fileVaultOnPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "FileVault is On.")
        let item = SecurityCheckup.fileVaultStatus(runner: runner)
        #expect(item.status == .pass)
        #expect(item.severity == .info)
    }

    @Test("FileVault off fails")
    func fileVaultOffFails() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "FileVault is Off.")
        let item = SecurityCheckup.fileVaultStatus(runner: runner)
        #expect(item.status == .fail)
        #expect(item.severity == .high)
    }

    @Test("FileVault malformed output warns")
    func fileVaultMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "something else entirely")
        let item = SecurityCheckup.fileVaultStatus(runner: runner)
        #expect(item.status == .warn)
    }

    @Test("FileVault command failure is skipped")
    func fileVaultFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "", exitCode: 1)
        #expect(SecurityCheckup.fileVaultStatus(runner: runner).status == .skipped)
    }
}


@Suite("SecurityCheckup Gatekeeper")
struct SecurityCheckupGatekeeperTests {
    @Test("Gatekeeper enabled passes")
    func gatekeeperEnabledPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "assessments enabled")
        let item = SecurityCheckup.gatekeeperStatus(runner: runner)
        #expect(item.status == .pass)
    }

    @Test("Gatekeeper disabled fails")
    func gatekeeperDisabledFails() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "assessments disabled")
        let item = SecurityCheckup.gatekeeperStatus(runner: runner)
        #expect(item.status == .fail)
        #expect(item.severity == .high)
    }

    @Test("Gatekeeper malformed output warns")
    func gatekeeperMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "huh")
        #expect(SecurityCheckup.gatekeeperStatus(runner: runner).status == .warn)
    }

    @Test("Gatekeeper command failure is skipped")
    func gatekeeperFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "", exitCode: 1)
        #expect(SecurityCheckup.gatekeeperStatus(runner: runner).status == .skipped)
    }
}


@Suite("SecurityCheckup updates")
struct SecurityCheckupUpdatesTests {
    private let fullOutput = """
    {
        AutomaticCheckEnabled = 1;
        AutomaticDownload = 1;
        AutomaticallyInstallMacOSUpdates = 1;
        CriticalUpdateInstall = 1;
    }
    """

    @Test("All update keys enabled passes")
    func updatesAllEnabledPasses() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain], fullOutput)
        let item = SecurityCheckup.automaticUpdatesStatus(runner: runner)
        #expect(item.status == .pass)
        #expect(item.category == .updates)
    }

    @Test("Missing update keys warn at low severity")
    func updatesMissingKeysWarn() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain],
                    """
                    {
                        AutomaticCheckEnabled = 1;
                        AutomaticDownload = 1;
                        CriticalUpdateInstall = 1;
                    }
                    """)
        let item = SecurityCheckup.automaticUpdatesStatus(runner: runner)
        #expect(item.status == .warn)
        #expect(item.severity == .low)
        #expect(item.detail.contains("AutomaticallyInstallMacOSUpdates"))
    }

    @Test("Explicitly disabled update setting warns at medium severity")
    func updatesDisabledWarnsMedium() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain],
                    """
                    {
                        AutomaticCheckEnabled = 0;
                        AutomaticDownload = 1;
                        AutomaticallyInstallMacOSUpdates = 1;
                        CriticalUpdateInstall = 1;
                    }
                    """)
        let item = SecurityCheckup.automaticUpdatesStatus(runner: runner)
        #expect(item.status == .warn)
        #expect(item.severity == .medium)
        #expect(item.detail.contains("AutomaticCheckEnabled"))
    }

    @Test("Unrecognized defaults output warns")
    func updatesMalformedWarns() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain], "not a plist dump")
        #expect(SecurityCheckup.automaticUpdatesStatus(runner: runner).status == .warn)
    }

    @Test("defaults failure is skipped")
    func updatesFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain], "", exitCode: 1)
        #expect(SecurityCheckup.automaticUpdatesStatus(runner: runner).status == .skipped)
    }
}


@Suite("SecurityCheckup Wi-Fi")
struct SecurityCheckupWiFiTests {
    private let hardwarePorts = """
    Hardware Port: Thunderbolt Bridge
    Device: bridge0

    Hardware Port: Wi-Fi
    Device: en0

    Hardware Port: Ethernet
    Device: en1
    """

    private func associatedRunner(ssid: String, profilerOutput: String,
                                  profilerExit: Int32 = 0) -> FakeCommandRunner {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"],
                    "Current Wi-Fi Network: \(ssid)")
        runner.stub(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"],
                    profilerOutput, exitCode: profilerExit)
        return runner
    }

    @Test("Open network fails at high severity")
    func openNetworkFails() {
        let runner = associatedRunner(ssid: "CafeFree", profilerOutput: "Security: None")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .fail)
        #expect(item.severity == .high)
        #expect(item.detail.contains("CafeFree"))
    }

    @Test("WPA2 network passes")
    func wpa2Passes() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "Security: WPA2 Personal")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .pass)
    }

    @Test("WPA3 network passes")
    func wpa3Passes() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "Security: WPA3")
        #expect(SecurityCheckup.wifiSecurity(runner: runner, interface: "en0").status == .pass)
    }

    @Test("Undeterminable security mode warns honestly")
    func unknownSecurityWarns() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "Channel: 6, Country Code: US")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .warn)
        #expect(item.severity == .medium)
    }

    @Test("system_profiler failure warns")
    func profilerFailureWarns() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "", profilerExit: 1)
        #expect(SecurityCheckup.wifiSecurity(runner: runner, interface: "en0").status == .warn)
    }

    @Test("Not associated is skipped")
    func notAssociatedSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"],
                    "You are not associated to any network.")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .skipped)
    }

    @Test("Interface is discovered from hardware ports when not given")
    func interfaceDiscovered() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-listallhardwareports"], hardwarePorts)
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"],
                    "Current Wi-Fi Network: HomeNet")
        runner.stub(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"],
                    "Security: WPA2 Personal")
        let item = SecurityCheckup.wifiSecurity(runner: runner)
        #expect(item.status == .pass)
        #expect(runner.calledWith([SecurityCheckCommands.networksetup, "-getairportnetwork", "en0"]))
    }

    @Test("Explicit interface skips hardware-port discovery")
    func explicitInterfaceSkipsDiscovery() {
        let runner = associatedRunner(ssid: "HomeNet", profilerOutput: "Security: WPA2 Personal")
        _ = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(!runner.calls.contains { $0.last == "-listallhardwareports" })
    }

    @Test("No Wi-Fi hardware is skipped")
    func noHardwareSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-listallhardwareports"],
                    "Hardware Port: Ethernet\nDevice: en1\n")
        let item = SecurityCheckup.wifiSecurity(runner: runner)
        #expect(item.status == .skipped)
    }

    @Test("hardware-port listing failure is skipped")
    func hardwareListingFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-listallhardwareports"], "", exitCode: 1)
        #expect(SecurityCheckup.wifiSecurity(runner: runner).status == .skipped)
    }

    private let redactedWPA3Summary = """
    <dictionary> {
      InterfaceType : WiFi
      SSID : <redacted>
      Security : FT_SAE
    }
    """

    @Test("ipconfig Security is read when networksetup cannot see the SSID")
    func ipconfigSecurityWithoutSSID() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.ipconfig, ["getsummary", "en0"], redactedWPA3Summary)
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"],
                    "You are not associated with an AirPort network.")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .pass)
        #expect(item.detail.contains("WPA3"))
        #expect(!item.detail.contains("redacted"))
        #expect(!runner.calls.contains { $0.first == SecurityCheckCommands.systemProfiler })
    }

    @Test("A redacted SSID counts as no name")
    func redactedSSID() {
        let summary = WiFiSummary(ipconfigSummary: redactedWPA3Summary)
        #expect(summary.ssid == nil)
        #expect(summary.security == "FT_SAE")
        #expect(WiFiSummary(ipconfigSummary: "  SSID : HomeNet\n  Security : WPA2_PSK\n").ssid == "HomeNet")
    }

    @Test("Security names are classified by their words",
          arguments: [("FT_SAE", WiFiSecurityMode.protected("WPA3")), ("WPA3 Personal", .protected("WPA3")),
                      ("WPA2 Personal", .protected("WPA2")), ("WPA2_PSK", .protected("WPA2")),
                      ("WPA2 Enterprise", .protected("WPA2")), ("WPA/WPA2 Personal", .protected("WPA2")),
                      ("None", .open), ("OPEN", .open), ("WEP", .wep), ("OWE", .protected("Enhanced Open (OWE)")),
                      ("", .unknown), ("Channel 6", .unknown)])
    func classifiesSecurity(raw: String, mode: WiFiSecurityMode) {
        #expect(WiFiSecurityMode(raw) == mode)
    }

    @Test("WEP fails at high severity")
    func wepFails() {
        let runner = associatedRunner(ssid: "OldNet", profilerOutput: "Security: WEP")
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .fail)
        #expect(item.severity == .high)
    }

    @Test("system_profiler's current network counts as associated without an SSID")
    func profilerCurrentNetworkWithoutSSID() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"],
                    "You are not associated with an AirPort network.")
        runner.stub(SecurityCheckCommands.systemProfiler, ["SPAirPortDataType"], """
                  Current Network Information:
                    <redacted>:
                      Security: None
                  Other Local Wi-Fi Networks:
                    HomeNet:
                      Security: WPA2 Personal
        """)
        let item = SecurityCheckup.wifiSecurity(runner: runner, interface: "en0")
        #expect(item.status == .fail)
        #expect(item.detail.contains("the current network"))
    }

    @Test("getairportnetwork failure is skipped")
    func airportNetworkFailureSkips() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.networksetup, ["-getairportnetwork", "en0"], "", exitCode: 1)
        #expect(SecurityCheckup.wifiSecurity(runner: runner, interface: "en0").status == .skipped)
    }
}


@Suite("SecurityCheckup report")
struct SecurityCheckupReportTests {
    @Test("Fully hardened machine passes every check with Wi-Fi skipped")
    func hardenedMachine() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"],
                    "System Integrity Protection status: enabled.")
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "FileVault is On.")
        runner.stub(SecurityCheckCommands.spctl, ["--status"], "assessments enabled")
        runner.stub(SecurityCheckCommands.defaults,
                    ["read", SecurityCheckCommands.softwareUpdateDomain],
                    """
                    {
                        AutomaticCheckEnabled = 1;
                        AutomaticDownload = 1;
                        AutomaticallyInstallMacOSUpdates = 1;
                        CriticalUpdateInstall = 1;
                    }
                    """)

        let report = SecurityCheckup.run(runner: runner)
        #expect(report.items.map(\.id).sorted() == MacCheck.shownCheckupIDs.sorted(), "only what This Mac shows runs")
        #expect(report.items.allSatisfy { $0.status == .pass || $0.status == .skipped })
        let wifi = report.items.first { $0.id == "wifi" }
        #expect(wifi?.status == .skipped)
        for executable in [SecurityCheckCommands.csrutil, SecurityCheckCommands.fdesetup,
                           SecurityCheckCommands.spctl, SecurityCheckCommands.defaults,
                           SecurityCheckCommands.networksetup] {
            #expect(runner.called(executable), "expected \(executable) to be called")
        }
        for executable in [SecurityCheckCommands.systemProfiler, SecurityCheckCommands.socketfilterfw, "/bin/ls", "/usr/sbin/scutil"] {
            #expect(!runner.called(executable), "\(executable) is not run")
        }
    }

    @Test("Report is sorted by severity, then category, then id")
    func reportSorted() {
        let runner = FakeCommandRunner()
        runner.stub(SecurityCheckCommands.csrutil, ["status"],
                    "System Integrity Protection status: disabled.")
        runner.stub(SecurityCheckCommands.fdesetup, ["status"], "FileVault is Off.")
        let report = SecurityCheckup.run(runner: runner)
        #expect(report.items.map(\.id) == ["sip", "filevault", "gatekeeper", "updates", "wifi"])
        for (lhs, rhs) in zip(report.items, report.items.dropFirst()) {
            #expect(lhs.severity >= rhs.severity)
            if lhs.severity == rhs.severity {
                let lhsOrder = SecurityCheckCategory.allCases.firstIndex(of: lhs.category) ?? 0
                let rhsOrder = SecurityCheckCategory.allCases.firstIndex(of: rhs.category) ?? 0
                #expect(lhsOrder <= rhsOrder)
                if lhs.category == rhs.category {
                    #expect(lhs.id <= rhs.id)
                }
            }
        }
    }

    @Test("Report round-trips through JSON")
    func reportCodableRoundTrip() throws {
        let report = SecurityCheckupReport(items: [probeItem(.pass), probeItem(.warn, severity: .medium)])
        let data = try JSONEncoder().encode(report)
        let decoded = try JSONDecoder().decode(SecurityCheckupReport.self, from: data)
        #expect(decoded == report)
    }
}