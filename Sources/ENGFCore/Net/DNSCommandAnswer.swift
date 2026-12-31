import ENGFRust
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
    static let excerptLength = 160

    enum Withheld: Equatable {
        case unreadable
        case command(String)
    }

    static func withheld(_ type: DNSRecordType, answer: Data) -> Withheld? {
        guard let found = answer.withUnsafeBytes({ engf_dns_withheld(type.rawValue, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) else { return nil }
        var block = PcapBlock(found)
        return block.optional { $0.text() }.map(Withheld.command) ?? .unreadable
    }

    public static func texts(in response: Data) -> [String]? {
        guard let found = response.withUnsafeBytes({ engf_dns_texts($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) else { return nil }
        var block = PcapBlock(found)
        return block.list { $0.text() }
    }

    public static func isCommand(_ text: String) -> Bool {
        var text = text
        return text.withUTF8 { engf_dns_is_command($0.baseAddress, $0.count) }
    }

    public static func excerpt(_ text: String) -> String {
        let line = text.split(whereSeparator: \.isNewline).joined(separator: " ")
        return line.count <= excerptLength ? line : String(line.prefix(excerptLength)) + "..."
    }
}
