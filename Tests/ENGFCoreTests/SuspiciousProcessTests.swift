import Foundation
import Testing
@testable import ENGFCore


@Suite("SuspiciousProcess registry")
struct SuspiciousProcessTests {
    private func finding(for app: AppIdentity) -> SecurityAlert? {
        let connection = Connection(app: app, endpoint: Endpoint(host: nil, ip: "198.51.100.9", port: 443, transport: .tcp),
                                    verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        return ProgramWatch().findings(in: [connection], now: Date()).tools.first
    }

    private func verdict(for app: AppIdentity) -> SuspiciousProcessEntry? {
        guard let finding = finding(for: app) else { return nil }
        return SuspiciousProcesses.registry.first { finding.message.hasPrefix("Suspicious process: \($0.name) →") && finding.severity == $0.severity }
    }

    private func verdict(forFile path: String) -> SuspiciousProcessEntry? {
        verdict(for: AppIdentity(name: "x", path: path, signing: CodeSigning(kind: .unsigned)))
    }


    @Test("Wiretap's twelve LOLBin names are present, case-insensitively")
    func wiretapListParity() {
        let wiretapNames = ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                            "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe",
                            "msiexec.exe", "schtasks.exe", "at.exe"]
        #expect(SuspiciousProcesses.wiretapEntries.map(\.name).sorted() == wiretapNames.sorted())
        for name in wiretapNames {
            let hit = verdict(forFile: name)
            #expect(hit?.name == name, "\(name) should match")
            #expect(hit?.fromWiretap == true)
            #expect(hit?.category == "lolbin")
        }
        #expect(SuspiciousProcesses.wiretapEntries.allSatisfy { $0.severity == .warning })
        #expect(SuspiciousProcesses.macOSEntries.allSatisfy { !$0.fromWiretap })
    }

    @Test("Cross-platform names match without the .exe, except the Unix `at` scheduler")
    func bareNameAliases() {
        #expect(verdict(forFile: "powershell")?.name == "powershell.exe")
        #expect(verdict(forFile: "pwsh")?.name == "powershell.exe")
        #expect(verdict(forFile: "PowerShell")?.name == "powershell.exe")
        #expect(verdict(forFile: "at") == nil)
        #expect(verdict(forFile: "at.exe")?.name == "at.exe")
        #expect(verdict(forFile: "attach") == nil)
    }


    @Test("Match is on the executable leaf, case-insensitive")
    func matchesOnExecutableLeaf() {
        #expect(verdict(forFile: "ngrok")?.category == "tunnel")
        #expect(verdict(forFile: "/usr/local/bin/ngrok")?.name == "ngrok")
        #expect(verdict(forFile: "/Applications/Ngrok.app/Contents/MacOS/Ngrok")?.name == "ngrok")
        #expect(verdict(forFile: "  Chisel  ")?.name == "chisel")
        #expect(verdict(forFile: "/Users/me/ngrok-helper") == nil)
        #expect(verdict(forFile: "") == nil)
        #expect(verdict(forFile: "/") == nil)
    }

    @Test("macOS tooling: tunnels warn, attack-only binaries are critical")
    func severitiesAndCategories() {
        let tunnel = verdict(forFile: "ngrok")
        #expect(tunnel?.severity == .warning && tunnel?.category == "tunnel")
        #expect(tunnel?.note.contains("from the internet into this Mac") == true)

        let psexec = verdict(forFile: "/Users/shared/PsExec")
        #expect(psexec?.category == "lateral-movement")
        #expect(psexec?.severity == .critical)
        #expect(psexec?.fromWiretap == false)

        #expect(verdict(forFile: "secretsdump.py")?.severity == .critical)
        #expect(verdict(forFile: "plink")?.category == "lateral-movement")
        #expect(verdict(forFile: "frpc")?.category == "tunnel")
    }

    @Test("Everyday binaries are not on the list")
    func ordinaryToolsAreQuiet() {
        for name in ["safari", "Safari", "/Applications/Firefox.app/Contents/MacOS/firefox",
                     "python3", "node", "ssh", "scp", "git", "curl", "nc", "tar", "cron",
                     "Google Chrome Helper", "loginwindow"] {
            #expect(verdict(forFile: name) == nil, "\(name) must not match")
        }
    }


    @Test("verdict(for:) reads the executable path first, then the display name")
    func verdictFromAppIdentity() throws {
        let chisel = AppIdentity(name: "Chisel", path: "/tmp/build/chisel", signing: CodeSigning(kind: .adHoc))
        let hit = try #require(verdict(for: chisel))
        #expect(hit.name == "chisel" && hit.severity == .critical)

        let spoof = AppIdentity(name: "certutil", path: "/Users/me/tools/updater", signing: CodeSigning(kind: .unsigned))
        #expect(verdict(for: spoof)?.name == "certutil.exe")

        let helper = AppIdentity(name: "Acme App", path: "/Applications/Acme.app/Contents/MacOS/Acme",
                                 helperName: "ngrok", signing: CodeSigning(kind: .developerID))
        #expect(verdict(for: helper)?.name == "ngrok")

        let clean = AppIdentity(name: "Notes", path: "/System/Applications/Notes.app/Contents/MacOS/Notes",
                                signing: .apple)
        #expect(verdict(for: clean) == nil)
    }

    @Test("Alert text names the binary, the destination and the reason")
    func alertText() throws {
        let chisel = AppIdentity(name: "chisel", path: "/opt/homebrew/bin/chisel", signing: CodeSigning(kind: .unsigned))
        let message = try #require(finding(for: chisel)).message
        #expect(message.contains("Suspicious process: chisel → 198.51.100.9"))
        #expect(message.contains("pivoting"))
    }

    @Test("Registry is well-formed and names are unique")
    func registryIsWellFormed() {
        let names = SuspiciousProcesses.registry.map { $0.name.lowercased() }
        #expect(Set(names).count == names.count)
        #expect(SuspiciousProcesses.registry.allSatisfy { !$0.note.isEmpty && !$0.category.isEmpty })
        #expect(SuspiciousProcesses.registry.count == 33)
    }
}
