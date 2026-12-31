import Foundation


public struct SuspiciousProcessEntry: Sendable, Codable, Hashable {
    public let name: String
    public let category: String
    public let note: String
    public let severity: AlertSeverity
    public let fromWiretap: Bool

    public init(name: String, category: String, severity: AlertSeverity, fromWiretap: Bool, note: String) {
        self.name = name; self.category = category; self.note = note
        self.severity = severity; self.fromWiretap = fromWiretap
    }
}

public enum SuspiciousProcesses {
    public static let wiretapEntries: [SuspiciousProcessEntry] = [
        .init(name: "cmd.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Windows command shell: download cradles and reverse shells. Essentially never runs on a healthy Mac.")),
        .init(name: "powershell.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("In-memory loader and download cradle (IEX, Invoke-WebRequest).")),
        .init(name: "wscript.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Runs .vbs/.js droppers delivered by mail or office macros.")),
        .init(name: "cscript.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Console variant of the same script host abuse.")),
        .init(name: "mshta.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Fetches and executes HTML application payloads, bypassing script-block rules.")),
        .init(name: "regsvr32.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Squiblydoo: remote script execution through scrobj.dll.")),
        .init(name: "certutil.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Encoded payload download and decode, using a trusted Windows binary.")),
        .init(name: "bitsadmin.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Background transfer job used to pull payloads past the firewall's normal path.")),
        .init(name: "rundll32.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Loads arbitrary DLLs, including ones fetched over the network.")),
        .init(name: "msiexec.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Installs remote packages (`/i https://…`) as a user-privileged install.")),
        .init(name: "schtasks.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Creates the persistence an intrusion just bought.")),
        .init(name: "at.exe", category: "lolbin", severity: .warning, fromWiretap: true,
              note: stored("Legacy scheduler with the same persistence role as schtasks.")),
    ]

    public static let macOSEntries: [SuspiciousProcessEntry] = [
        .init(name: "ngrok", category: "tunnel", severity: .warning, fromWiretap: false,
              note: stored("Public tunnel client: opens a path from the internet into this Mac, past the firewall's whole premise.")),
        .init(name: "cloudflared", category: "tunnel", severity: .warning, fromWiretap: false,
              note: stored("Zero-trust tunnel client. Widely legitimate, but it is still an inbound path.")),
        .init(name: "frpc", category: "tunnel", severity: .warning, fromWiretap: false,
              note: stored("frp tunnel client: reverse-tunnels services to an attacker-controlled server.")),
        .init(name: "frps", category: "tunnel", severity: .warning, fromWiretap: false,
              note: stored("frp tunnel host: this Mac is the rendezvous point for someone else's tunnels.")),
        .init(name: "chisel", category: "tunnel", severity: .critical, fromWiretap: false,
              note: stored("HTTP/2 tunnelling tool built for pivoting; there is no ordinary reason to run it on a Mac.")),
        .init(name: "bore", category: "tunnel", severity: .warning, fromWiretap: false,
              note: stored("Minimal public-port forwarder, same exposure shape as ngrok.")),
        .init(name: "pagekite", category: "tunnel", severity: .warning, fromWiretap: false,
              note: stored("Makes a local port reachable through a public proxy.")),
        .init(name: "rathp", category: "tunnel", severity: .critical, fromWiretap: false,
              note: stored("RAT through HTTP/SMTP: an implant that dials out to stay reachable.")),
        .init(name: "psexec", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: stored("Remote service creation for lateral movement; a Mac running it is moving, not working.")),
        .init(name: "psexec.py", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: stored("Impacket's PsExec over SMB (shebang-launched, so the script name is the process name).")),
        .init(name: "smbexec.py", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: stored("Impacket's agentless SMB command execution.")),
        .init(name: "wmiexec.py", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: stored("Impacket's WMI command execution.")),
        .init(name: "atexec.py", category: "lateral-movement", severity: .critical, fromWiretap: false,
              note: stored("Impacket's scheduled-task command execution.")),
        .init(name: "secretsdump.py", category: "offensive-tool", severity: .critical, fromWiretap: false,
              note: stored("Remote credential harvesting (SAM/NTDS/LSA secrets).")),
        .init(name: "ntlmrelayx.py", category: "offensive-tool", severity: .critical, fromWiretap: false,
              note: stored("NTLM relay server: replays this machine's authentication against other hosts.")),
        .init(name: "plink", category: "lateral-movement", severity: .warning, fromWiretap: false,
              note: stored("PuTTY's CLI SSH: scripted remote shells and `-R`/`-L` port forwarding.")),
        .init(name: "sshpass", category: "lateral-movement", severity: .warning, fromWiretap: false,
              note: stored("Feeds a password to SSH non-interactively: the wrapper automation and credential-stuffing scripts use.")),
        .init(name: "socat", category: "pivot-shell", severity: .warning, fromWiretap: false,
              note: stored("Arbitrary socket relay, the classic `EXEC:` bind shell.")),
        .init(name: "ncat", category: "pivot-shell", severity: .warning, fromWiretap: false,
              note: stored("Nmap's netcat with `--sh-exec`; plain `nc` is deliberately not listed, it is an everyday admin tool.")),
        .init(name: "ligolo", category: "pivot-shell", severity: .critical, fromWiretap: false,
              note: stored("Ligolo-ng proxy/implant: turns this Mac into a network pivot.")),
        .init(name: "mimikatz", category: "offensive-tool", severity: .critical, fromWiretap: false,
              note: stored("Credential dumper. Its presence on a Mac means someone carried it in.")),
    ]

    public static let registry: [SuspiciousProcessEntry] = wiretapEntries + macOSEntries

    static let names: [(name: String, entry: Int)] = {
        let places = Dictionary(uniqueKeysWithValues: registry.enumerated().map { (DomainName.normalize($1.name), $0) })
        return places.map { ($0, $1) } + aliases.compactMap { alias, name in places[name].map { (alias, $0) } }
    }()

    static let aliases: [String: String] = [
        "cmd": "cmd.exe",
        "powershell": "powershell.exe",
        "pwsh": "powershell.exe",
        "wscript": "wscript.exe",
        "cscript": "cscript.exe",
        "mshta": "mshta.exe",
        "regsvr32": "regsvr32.exe",
        "certutil": "certutil.exe",
        "bitsadmin": "bitsadmin.exe",
        "rundll32": "rundll32.exe",
        "msiexec": "msiexec.exe",
        "schtasks": "schtasks.exe",
    ]
}
