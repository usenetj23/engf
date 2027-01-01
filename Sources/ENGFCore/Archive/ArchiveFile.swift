import ENGFRust
import Foundation

final class ArchiveFile {
    enum Kind: UInt8 { case backup, rules, snapshot, keyed }

    enum Refusal: Error { case tooLarge, unreadable, newer(Int), invalid(String) }

    private let file: OpaquePointer
    private init(_ file: OpaquePointer) { self.file = file }
    deinit { engf_file_free(file) }

    static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        return encoder
    }()

    static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        return decoder
    }()


    static func read(_ kind: Kind, _ data: Data) throws -> ArchiveFile {
        var code: UInt8 = 0
        let read = data.withUnsafeBytes { engf_file_read(kind.rawValue, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, &code) }
        guard let read else { throw code == 1 ? Refusal.tooLarge : .unreadable }
        let file = ArchiveFile(read)
        let usable = WireReader.texts(WireReader.filled { engf_file_expressions(read, $0, $1) }).map { HostRegex.isValid($0) ? UInt8(1) : 0 }
        let found = WireReader.filled { engf_file_check(read, usable, usable.count, $0, $1) }
        if !found.isEmpty { throw Self.refusal(found) }
        return file
    }

    private static func refusal(_ bytes: [UInt8]) -> Refusal {
        var reader = WireReader(bytes)
        guard let code = reader.number(UInt8.self), let number = reader.number(Int64.self), let text = reader.text() else { return .unreadable }
        func rule(_ sentence: (Rule) -> String) -> Refusal {
            guard let rule = try? decoder.decode(Rule.self, from: Data(text.utf8)) else { return .unreadable }
            return .invalid(sentence(rule))
        }
        switch code {
        case 1: return .tooLarge
        case 3: return .newer(Int(number))
        case 4: return .invalid(tr("it holds no rule group"))
        case 5: return .invalid(tr("host group “\(text)” has too many or unreadable entries"))
        case 6: return .invalid(tr("port group “\(text)” has too many or unreadable entries"))
        case 7: return .invalid(tr("too many or unreadable schedules"))
        case 8: return rule { tr("rule “\($0.displayName())”: \(RuleValidator.sentence(UInt8(clamping: number), $0))") }
        case 9: return rule { tr("rule “\($0.displayName())” refers to a missing group") }
        case 10: return .invalid(tr("it holds more than the filter can take"))
        default: return .unreadable
        }
    }

    func known<T: Decodable>(_ type: T.Type) throws -> T {
        let json = WireReader.filled(room: 64 << 10) { engf_file_known(file, $0, $1) }
        do { return try Self.decoder.decode(type, from: Data(json)) } catch { throw Refusal.unreadable }
    }

    func fill(_ backup: inout SettingsBackup) {
        for index in backup.blocklists.indices {
            backup.blocklists[index].entries = engf_file_entries(file, index).map { BlocklistEntries(texts: TextList(taking: $0)) } ?? []
        }
    }

    static func header(_ data: Data) -> ConfigurationSnapshot.Header? {
        let json = data.withUnsafeBytes { bytes in
            WireReader.filled { engf_file_header(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, $0, $1) }
        }
        return try? decoder.decode(ConfigurationSnapshot.Header.self, from: Data(json))
    }


    convenience init(_ archive: RulesArchive) throws { try self.init(.rules, archive, lists: []) }

    convenience init(_ backup: SettingsBackup) throws {
        let (bare, lists) = backup.withoutEntries
        try self.init(.backup, bare, lists: lists)
    }

    convenience init(_ snapshot: ConfigurationSnapshot) throws {
        var bare = snapshot
        let (backup, lists) = snapshot.backup.withoutEntries
        bare.backup = backup
        try self.init(.snapshot, bare, lists: lists)
    }

    convenience init(_ keyed: KeyedBackup) throws {
        let (backup, lists) = keyed.backup.withoutEntries
        try self.init(.keyed, KeyedBackup(backup: backup, feedKeys: keyed.feedKeys, aiKeys: keyed.aiKeys), lists: lists)
    }

    private convenience init(_ kind: Kind, _ contents: some Encodable, lists: [BlocklistEntries]) throws {
        let json = try Self.encoder.encode(contents)
        let handles = lists.map { $0.texts?.withHandle(Optional.some) }
        let made = withExtendedLifetime(lists) {
            json.withUnsafeBytes { engf_file_make(kind.rawValue, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, handles, handles.count, nil, 0) }
        }
        guard let made else { throw Refusal.unreadable }
        self.init(made)
    }

    var written: Data {
        var length = 0
        let bytes = engf_file_written(file, &length)
        return Data(bytes: bytes, count: length)
    }


    private static func text(_ write: (UnsafeMutablePointer<UInt8>?, Int) -> Int) -> String { String(decoding: WireReader.filled(room: 64, write), as: UTF8.self) }

    var fingerprint: String { Self.text { engf_file_fingerprint(file, $0, $1) } }

    static func digest(of entries: BlocklistEntries) -> String {
        guard let texts = entries.texts else { return text { engf_names_digest(nil, $0, $1) } }
        return texts.withHandle { names in text { engf_names_digest(names, $0, $1) } }
    }

    var leftOut: [UUID: String] {
        let texts = WireReader.texts(WireReader.filled { engf_file_left_out(file, $0, $1) })
        let pairs = stride(from: 0, to: texts.count - 1, by: 2).compactMap { index in UUID(uuidString: texts[index]).map { ($0, texts[index + 1]) } }
        return Dictionary(pairs, uniquingKeysWith: { first, _ in first })
    }

    func differingSettings(from other: ArchiveFile) -> [String] { WireReader.texts(WireReader.filled { engf_file_differing_settings(file, other.file, $0, $1) }) }

    func saysTheSame(as other: ArchiveFile) -> Bool { engf_file_same(file, other.file) }
}

private extension SettingsBackup {
    var withoutEntries: (SettingsBackup, [BlocklistEntries]) {
        var bare = self
        for index in bare.blocklists.indices { bare.blocklists[index].entries = [] }
        return (bare, blocklists.map(\.entries))
    }
}

public enum RuleValidator {
    public static func validate(_ rule: Rule) -> [String] {
        guard let json = try? ArchiveFile.encoder.encode(rule) else { return [tr("it could not be read")] }
        var isUsable = true
        if case .regex(let pattern) = rule.condition.server { isUsable = HostRegex.isValid(pattern) }
        var isRead = true
        let faults = json.withUnsafeBytes { bytes in
            WireReader.filled(room: 16) { out, room in
                let count = engf_rule_faults(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, isUsable, out, room)
                isRead = count >= 0
                return max(0, count)
            }
        }
        return isRead ? faults.map { sentence($0, rule) } : [tr("it could not be read")]
    }

    static func sentence(_ fault: UInt8, _ rule: Rule) -> String {
        switch (fault, rule.condition.server, rule.condition.port) {
        case (0, .host(let name), _): tr("“\(name)” is not a valid host name")
        case (1, .domain(let name), _): tr("“\(name)” is not a valid domain")
        case (2, .regex(let pattern), _): tr("“\(pattern)” is not a valid regular expression (at most \(HostRegex.maxPatternLength) characters)")
        case (3, .unsupported(let kind, _), _): tr("this version of eNGF does not know the server kind “\(kind)”")
        case (4, _, _): tr("a rule that only continues needs something to do")
        case (5, _, _): tr("a rule cannot switch to or from only continuing on a schedule")
        case (6, _, .range(let low, let high)): tr("port range \(String(low)) to \(String(high)) is reversed")
        case (7, _, _): tr("port 0 is not valid")
        case (8, _, _): rule.routeVia?.problem ?? tr("it could not be read")
        default: tr("it could not be read")
        }
    }
}
