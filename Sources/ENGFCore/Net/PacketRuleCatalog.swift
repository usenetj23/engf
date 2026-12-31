import Foundation

public enum PacketRuleCatalog {
    public struct Entry: Sendable, Identifiable, Hashable {
        public var sid: Int
        public var name: String
        public var group: String
        public var line: String
        public var id: Int { sid }
    }

    public static let all: [Entry] = [
        entry(1, stored("Passwords"), stored("HTTP Basic authentication"), "tcp any any -> any any", #"content:"Authorization|3a| Basic "; nocase"#, 1),
        entry(2, stored("Passwords"), stored("Password in an unencrypted form post"), "tcp any any -> any 80", #"content:"POST "; depth:5; content:"password="; nocase"#, 1),
        entry(3, stored("Passwords"), stored("FTP password"), "tcp any any -> any 21", #"content:"PASS "; depth:5"#, 1),
        entry(4, stored("Passwords"), stored("POP3 password"), "tcp any any -> any 110", #"content:"PASS "; depth:5"#, 1),
        entry(5, stored("Passwords"), stored("Private key sent unencrypted"), "tcp any any -> any any", #"content:"-----BEGIN"; content:"PRIVATE KEY-----"; distance:0"#, 1),
        entry(6, stored("Unencrypted services"), "Telnet", "tcp any any -> any 23", "", 2),
        entry(7, stored("Unencrypted services"), "FTP", "tcp any any -> any 21", "", 3),
        entry(8, stored("Remote access"), stored("Remote Desktop to the internet"), "tcp any any -> $EXTERNAL_NET 3389", "", 2),
        entry(9, stored("Remote access"), stored("VNC to the internet"), "tcp any any -> $EXTERNAL_NET 5900:5905", "", 2),
        entry(10, stored("Remote access"), "TeamViewer", "tcp any any -> $EXTERNAL_NET 5938", "", 3),
        entry(11, stored("Remote access"), "AnyDesk", "tcp any any -> $EXTERNAL_NET 6568", "", 3),
        entry(12, stored("Exposure"), stored("File sharing (SMB) to the internet"), "tcp any any -> $EXTERNAL_NET 445", "", 1),
        entry(13, stored("Exposure"), stored("UPnP discovery to the internet"), "udp any any -> $EXTERNAL_NET 1900", "", 2),
        entry(14, stored("Name lookups"), stored("Unencrypted DNS to the internet"), "udp any any -> $EXTERNAL_NET 53", "", 3),
        entry(15, stored("Name lookups"), "DNS over TLS", "tcp any any -> $EXTERNAL_NET 853", "", 3),
        entry(16, stored("Malware"), stored("Mining pool protocol"), "tcp any any -> any any", #"content:"mining.subscribe""#, 1),
        entry(17, stored("Malware"), stored("Common reverse shell port"), "tcp any any -> $EXTERNAL_NET [4444,31337]", "", 2),
        entry(18, stored("Malware"), stored("Large ping payload"), "icmp any any -> $EXTERNAL_NET any", "itype:8; dsize:>512", 2),
        entry(19, stored("Anonymity"), stored("Tor default ports"), "tcp any any -> $EXTERNAL_NET [9001,9030]", "", 3),
        entry(20, stored("Tools"), stored("curl over unencrypted HTTP"), "tcp any any -> any 80", #"content:"User-Agent|3a| curl/"; nocase"#, 3),
        entry(21, stored("API keys"), stored("Anthropic API key sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"sk-ant-""#, 1),
        entry(22, stored("API keys"), stored("OpenAI API key sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"sk-proj-""#, 2),
        entry(23, stored("API keys"), stored("GitHub token sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"ghp_""#, 1),
        entry(24, stored("API keys"), stored("GitHub token sent unencrypted (fine-grained)"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"github_pat_""#, 1),
        entry(25, stored("API keys"), stored("GitLab token sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"glpat-""#, 1),
        entry(26, stored("API keys"), stored("Slack token sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"xoxb-""#, 1),
        entry(27, stored("API keys"), stored("Slack user token sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"xoxp-""#, 1),
        entry(28, stored("API keys"), stored("Stripe secret key sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"sk_live_""#, 1),
        entry(29, stored("API keys"), stored("Google API key sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"HTTP/1."; content:"AIzaSy""#, 2),
        entry(30, stored("API keys"), stored("API key header sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"|0a|x-api-key|3a|"; nocase"#, 2),
        entry(31, stored("API keys"), stored("Access token sent unencrypted"), "tcp any any -> any any", #"flow:to_server; content:"|0a|Authorization|3a| Bearer "; nocase"#, 2),
    ]

    public static let reservedSIDs: ClosedRange<Int> = 1_000_000 ... 1_000_999

    public static let liveDefaults: Set<Int> = Set(all.filter { $0.line.contains("content:") }.map(\.sid))

    public static let revision = 2

    static let earlierLiveDefaults: Set<Int> = [1_000_001, 1_000_002, 1_000_003, 1_000_004, 1_000_005, 1_000_016, 1_000_020]

    public static var groups: [String] {
        var seen: [String] = []
        for entry in all where !seen.contains(entry.group) { seen.append(entry.group) }
        return seen
    }

    public static func text(enabled: Set<Int>) -> String {
        all.filter { enabled.contains($0.sid) }.map(\.line).joined(separator: "\n")
    }

    private static func entry(_ n: Int, _ group: String, _ name: String, _ header: String, _ options: String, _ priority: Int) -> Entry {
        let sid = 1_000_000 + n
        let middle = options.isEmpty ? "" : "\(options); "
        return Entry(sid: sid, name: name, group: group,
                     line: "alert \(header) (msg:\"\(name)\"; \(middle)priority:\(priority); sid:\(sid);)")
    }
}
