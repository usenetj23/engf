import Foundation

public struct DNSCommandAnswer: Sendable, Codable, Hashable {
    public var name: String
    public var application: String?
    public var server: String
    public var host: String?
    public var excerpt: String
    public var at: Date

    public init(name: String, application: String?, server: String, host: String? = nil, excerpt: String, at: Date) {
        self.name = name; self.application = application; self.server = server; self.host = host; self.excerpt = excerpt
        self.at = at
    }
}

public enum DNSTXTInspector {
    static let txtType: UInt16 = 16
    static let anyType: UInt16 = 255
    static let excerptLength = 160

    private static let launchers: Set<String> = [
        "powershell", "powershell.exe", "pwsh", "cmd", "cmd.exe", "mshta", "mshta.exe", "rundll32", "regsvr32",
        "wscript", "cscript", "iex", "invoke-expression", "osascript", "bash", "sh", "zsh", "python", "python3",
        "perl", "ruby", "node", "eval", "exec",
    ]
    private static let fetchers: Set<String> = [
        "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "certutil", "bitsadmin",
        "start-bitstransfer", "downloadstring", "downloadfile",
    ]
    private static let flags: Set<String> = [
        "-c", "-e", "/c", "/k", "-command", "-nop", "-noprofile", "-enc", "-encodedcommand", "-ec",
        "-w", "-windowstyle", "hidden", "-exec", "-executionpolicy", "bypass", "-d", "--decode",
    ]

    public static func applies(to type: DNSRecordType?) -> Bool {
        guard let type else { return false }
        return type.rawValue == txtType || type.rawValue == anyType
    }

    public static func command(in response: Data) -> String? {
        texts(in: response)?.first(where: isCommand)
    }

    public static func texts(in response: Data) -> [String]? {
        guard let packet = try? DNSPacket.parse(response) else { return nil }
        return packet.records.filter { $0.type.rawValue == txtType }.map { joined($0.data) }
    }

    public static func isCommand(_ text: String) -> Bool {
        let lower = text.lowercased()
        let words = Set(lower.split { $0.isWhitespace || "|;&()\"'`${}<>,".contains($0) }.map(String.init))
        let programs = Set(words.map(program))
        let hasPipe = lower.contains("|")
        let launcher = !programs.isDisjoint(with: launchers)
        let fetcher = !programs.isDisjoint(with: fetchers) || lower.contains("net.webclient")
        let flag = !words.isDisjoint(with: flags)
        return (launcher && (fetcher || flag || hasPipe)) || (fetcher && hasPipe)
    }

    private static func program(_ word: String) -> String {
        guard !word.contains("://") else { return word }
        let last = word.split { $0 == "/" || $0 == "\\" }.last.map(String.init) ?? word
        return last.hasSuffix(".exe") ? String(last.dropLast(4)) : last
    }

    public static func excerpt(_ text: String) -> String {
        let line = text.split(whereSeparator: \.isNewline).joined(separator: " ")
        return line.count <= excerptLength ? line : String(line.prefix(excerptLength)) + "..."
    }

    private static func joined(_ data: [UInt8]) -> String {
        var bytes: [UInt8] = []
        var index = 0
        while index < data.count {
            let length = Int(data[index])
            index += 1
            let end = min(index + length, data.count)
            bytes += data[index..<end]
            index = end
        }
        return String(decoding: bytes, as: UTF8.self)
    }
}
