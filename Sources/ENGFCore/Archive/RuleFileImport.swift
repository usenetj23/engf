import ENGFRust
import Foundation

public enum RuleFileImport {

    public struct ListBlocklist: Sendable {
        public var name: String
        public var entries: BlocklistEntries
        public var skippedLines: Int
        public var isEnabled = true
        public var isWhole = true
        public var isBlocklist: Bool { !entries.isEmpty && isEnabled && isWhole }
    }

    public struct Result: Sendable {
        public var group: RuleGroup
        public var rules: [Rule]
        public var blocklists: [ListBlocklist]
        public var warnings: [String]
        public var skippedRules: Int
    }

    public static let maxBytes = 64 * 1024 * 1024
    public static let maxRules = 50_000

    public enum ImportError: LocalizedError {
        case tooLarge
        case unreadable
        case noRules
        case allSkipped([String])

        public var errorDescription: String? {
            switch self {
            case .tooLarge: tr("The file is larger than 64 MB.")
            case .unreadable: tr("The file is not a valid JSON rule file.")
            case .noRules: tr("The file contains no rules.")
            case .allSkipped(let reasons):
                ([tr("The file contains no rules."), ""] + reasons.prefix(3) + (reasons.count > 3 ? [tr("and \(reasons.count - 3) more")] : [])).joined(separator: "\n")
            }
        }
    }

    private static let luLu: UInt8 = 2

    public static func looksLikeRuleFile(_ data: Data) -> Bool {
        data.count <= maxBytes && data.withUnsafeBytes { engf_rule_file_format($0.bindMemory(to: UInt8.self).baseAddress, $0.count) } != 0
    }

    public static func parse(_ data: Data, now: Date = Date(), takesLuLu: Bool = true) throws -> Result {
        guard data.count <= maxBytes else { throw ImportError.tooLarge }
        let read = data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return WireReader.filled(room: bytes.count + 1024) { engf_rule_file_read(bytes.baseAddress, bytes.count, now.timeIntervalSince1970, $0, $1) }
        }
        var reader = WireReader(read)
        guard let format = reader.number(UInt8.self), format != luLu || takesLuLu, let hasAny = reader.flag() else { throw ImportError.unreadable }
        guard let result = result(&reader, isLuLu: format == luLu) else { throw ImportError.unreadable }
        guard hasAny else { throw result.warnings.isEmpty ? ImportError.noRules : .allSkipped(result.warnings) }
        return result
    }

    private static func result(_ reader: inout WireReader, isLuLu: Bool) -> Result? {
        guard let name = reader.text(), let skipped = reader.number(UInt32.self) else { return nil }
        let group = RuleGroup(name: isLuLu ? LuLuImport.groupName : name.isEmpty ? unnamedGroup : name, color: .purple)
        guard let rules = reader.list({ $0.importedRules(in: group.id) }), let lists = reader.list({ $0.importedList(of: group.name) }),
              let notes = reader.list({ $0.importNote() }) else { return nil }
        return Result(group: group, rules: rules.flatMap(\.self), blocklists: lists, warnings: notes, skippedRules: Int(skipped))
    }

    public static let unnamedGroup = stored("Imported rules")
}

private extension WireReader {
    mutating func importedApp() -> AppRef? {
        guard let name = text(), let bundle = optionalText(), let team = optionalText(), let path = optionalText(), let isByPath = flag() else { return nil }
        return AppRef(name: name, bundleID: bundle, teamID: team, path: path, identifyBy: isByPath ? .path : .signature)
    }

    mutating func importedRules(in group: UUID) -> [Rule]? {
        guard let action = number(UInt8.self).flatMap(RuleAction.init(wireCode:)), let isEnabled = flag(), let isPriority = flag(),
              let expires = optionalWhole(), let app = optional({ $0.importedApp() }), let startedBy = optional({ $0.importedApp() }),
              let servers = list({ $0.importedServer() }), let ports = list({ $0.importedPort() }), let transport = importedTransport(),
              let way = number(UInt8.self), let direction = DirectionMatcher.allCases.dropFirst(Int(way)).first else { return nil }
        let lifetime = expires.map { RuleLifetime.until(Date(timeIntervalSince1970: Double($0))) } ?? .forever
        return servers.flatMap { server in
            ports.map { port in
                Rule(action: action,
                     condition: RuleCondition(app: app.map(AppMatcher.app) ?? .any, server: server, port: port, transport: transport,
                                              direction: direction, interface: .any, geo: .any, via: startedBy),
                     isEnabled: isEnabled, lifetime: lifetime, groupID: group, isPriority: isPriority)
            }
        }
    }

    mutating func importedList(of group: String) -> RuleFileImport.ListBlocklist? {
        guard let rule = optional({ $0.number(UInt32.self) }), let skipped = number(UInt32.self), let isEnabled = flag(), let isWhole = flag(),
              let written = raw() else { return nil }
        let name = rule.map { stored("\(group) (list \(String($0 + 1)))") } ?? stored("\(group) (denied servers)")
        return RuleFileImport.ListBlocklist(name: name, entries: BlocklistEntries(texts: TextList(written: written)), skippedLines: Int(skipped),
                                            isEnabled: isEnabled, isWhole: isWhole)
    }

    mutating func importNote() -> String? {
        guard let kind = number(UInt8.self) else { return nil }
        let subject: String?
        var rule = ""
        switch kind {
        case 0:
            guard let index = number(UInt32.self) else { return nil }
            rule = String(index + 1)
            subject = tr("Rule \(rule)")
        case 1: subject = tr("Denied addresses")
        default: subject = text()
        }
        guard let subject, let note = number(UInt8.self).flatMap(RuleFileNote.init), let text = text(), let count = number(UInt32.self) else { return nil }
        return note.words(subject, text, Int(count), rule: rule)
    }
}

private enum RuleFileNote: UInt8 {
    case unknownAction, unreadableField, unknownPriority, listNotDenied, tooManyRules, unknownProtocol, unknownDirection, teamOnly, invalidBundle
    case appGroup, unknownProcess, wildcardPath, bpf, unknownRemote, invalidDomain, invalidHost, unsupportedWildcard, invalidWildcard
    case unsupportedRange, invalidRange, invalidAddress, unreadablePorts, invalidPortRange, invalidPort, noPort, tooManyDenied, tooManyListed
    case emptyList, madeByLuLu, luLuAction, luLuDate, luLuExpired, luLuNoPath, luLuFolder, luLuAddress, luLuLimit

    func words(_ where_: String, _ text: String, _ count: Int, rule: String) -> String {
        switch self {
        case .unknownAction: tr("\(where_): unknown action: skipped")
        case .unreadableField: tr("\(where_): unreadable \(text) value: skipped (not widened to any)")
        case .unknownPriority: tr("\(where_): unknown priority value '\(text)': treated as normal")
        case .listNotDenied: tr("\(where_): allow/ask list rules have no blocklist counterpart: skipped")
        case .tooManyRules: tr("\(where_): expands to \(count) rules, past the import limit of \(RuleFileImport.maxRules): skipped")
        case .unknownProtocol: tr("\(where_): unknown protocol '\(text)': skipped (not widened to any)")
        case .unknownDirection: tr("\(where_): unknown direction '\(text)': treated as outgoing")
        case .teamOnly: tr("\(where_): team-only identifier '\(text)': skipped")
        case .invalidBundle: tr("\(where_): invalid bundle id '\(text)': skipped")
        case .appGroup: tr("\(where_): app group '\(text)' has no eNGF counterpart: skipped (not widened to any)")
        case .unknownProcess: tr("\(where_): unknown process reference '\(text)': skipped")
        case .wildcardPath: tr("\(where_): wildcard path '\(text)' kept as-is (review it, it will not match)")
        case .bpf: tr("\(where_): BPF device access has no eNGF counterpart: skipped")
        case .unknownRemote: tr("\(where_): unknown remote '\(text)': skipped")
        case .invalidDomain: tr("\(where_): invalid domain '\(text)': skipped")
        case .invalidHost: tr("\(where_): invalid host '\(text)': skipped")
        case .unsupportedWildcard: tr("\(where_): unsupported wildcard address '\(text)': skipped")
        case .invalidWildcard: tr("\(where_): invalid wildcard address '\(text)': skipped")
        case .unsupportedRange: tr("\(where_): unsupported address range '\(text)': skipped")
        case .invalidRange: tr("\(where_): invalid address range '\(text)': skipped")
        case .invalidAddress: tr("\(where_): invalid address '\(text)': skipped")
        case .unreadablePorts: tr("\(where_): unreadable ports value: skipped")
        case .invalidPortRange: tr("\(where_): invalid port range '\(text)': skipped")
        case .invalidPort: tr("\(where_): invalid port '\(text)': skipped")
        case .noPort: tr("\(where_): no usable port in '\(text)': skipped")
        case .tooManyDenied: tr("The file denies more than \(count) servers; only the first \(count) were imported")
        case .tooManyListed: tr("Rule \(rule): the list holds more than \(count) entries; only the first \(count) were imported")
        case .emptyList: tr("Rule \(rule): list rule produced no valid entries: skipped")
        case .madeByLuLu: tr("\(count) Allow rules that LuLu made on its own were left out")
        case .luLuAction: skipped(where_, tr("unknown action"))
        case .luLuDate: skipped(where_, tr("unreadable expiration"))
        case .luLuExpired: skipped(where_, tr("expired"))
        case .luLuNoPath: skipped(where_, tr("no program path"))
        case .luLuFolder: skipped(where_, tr("a rule for a folder has no eNGF counterpart"))
        case .luLuAddress: skipped(where_, tr("this address pattern has no eNGF counterpart"))
        case .luLuLimit: skipped(where_, tr("past the import limit"))
        }
    }

    private func skipped(_ name: String, _ why: String) -> String { tr("\(name): \(why): skipped") }
}

extension WireReader {
    mutating func importedServer() -> ServerMatcher? {
        switch number(UInt8.self) {
        case 0: .any
        case 1: .network(.localNetwork)
        case 2: text().map(ServerMatcher.host)
        case 3: text().map(ServerMatcher.domain)
        case 4: raw().flatMap { bytes in number(UInt8.self).map { .cidr(CIDR(network: IPAddress(rawBytes: bytes), prefixLength: Int($0))) } }
        default: nil
        }
    }

    mutating func importedPort() -> PortMatcher? {
        guard let kind = number(UInt8.self), let low = number(UInt16.self), let high = number(UInt16.self) else { return nil }
        return kind == 0 ? .any : kind == 1 ? .single(low) : .range(low, high)
    }

    mutating func importedTransport() -> TransportMatcher? {
        number(UInt8.self).flatMap { code in TransportMatcher.allCases.first { $0.wireCode == code } }
    }
}
