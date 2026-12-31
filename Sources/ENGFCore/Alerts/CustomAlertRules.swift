import Foundation



public enum CustomRuleField: String, Sendable, Codable, CaseIterable, Hashable, Identifiable {
    case remoteIP
    case remotePort
    case processName
    case domainOrSNI
    case `protocol`
    case direction
    case sizeBytes
    case ja3

    public var id: String { rawValue }
    var place: UInt8 { UInt8(Self.allCases.firstIndex(of: self) ?? 0) }
    public var title: String {
        switch self {
        case .remoteIP: tr("Remote IP"); case .remotePort: tr("Remote port"); case .processName: tr("Process")
        case .domainOrSNI: tr("Domain / SNI"); case .protocol: tr("Protocol"); case .direction: tr("Direction")
        case .sizeBytes: tr("Size"); case .ja3: "JA3"
        }
    }
}

public enum CustomRuleOperator: String, Sendable, Codable, CaseIterable, Hashable {
    case equals, notEquals, contains, startsWith, endsWith, domainSuffix
    case cidr, greaterThan, lessThan, between

    public var title: String {
        switch self {
        case .equals: "="; case .notEquals: "≠"; case .contains: tr("contains"); case .startsWith: tr("starts with")
        case .endsWith: tr("ends with"); case .domainSuffix: tr("in domain"); case .cidr: tr("in CIDR")
        case .greaterThan: ">"; case .lessThan: "<"; case .between: tr("between")
        }
    }
    public var takesUpperBound: Bool { self == .between }

    public static func supported(for field: CustomRuleField) -> [CustomRuleOperator] {
        Tool.operators.read({ $0.byte(field.place) }) { $0.raw()?.map { allCases[Int($0)] } } ?? [.equals]
    }
}

public struct CustomRuleProblem: Error, Sendable, Hashable, CustomStringConvertible {
    public let reason: String
    public init(_ reason: String) { self.reason = reason }
    public var description: String { reason }
}


public struct CustomRuleClause: Sendable, Hashable, Encodable {
    public var field: CustomRuleField
    public var op: CustomRuleOperator
    public var values: [String]
    public var upperValues: [String]

    public init(field: CustomRuleField, op: CustomRuleOperator, values: [String], upperValues: [String] = []) {
        self.field = field; self.op = op
        self.values = values.map { $0.trimmingCharacters(in: .whitespaces) }
        self.upperValues = upperValues.map { $0.trimmingCharacters(in: .whitespaces) }
    }

    public func validationProblem() -> String? { Self.problem(hasTitle: true, [self]) }

    fileprivate static func problem(hasTitle: Bool, _ clauses: [CustomRuleClause]) -> String? {
        Tool.customRule.read {
            $0.flag(hasTitle)
            $0.list(clauses) { wire, clause in
                wire.byte(clause.field.place)
                wire.byte(UInt8(CustomRuleOperator.allCases.firstIndex(of: clause.op) ?? 0))
                wire.list(clause.values) { $0.exactText($1); $0.count($1.count) }
                wire.list(clause.upperValues) { $0.exactText($1) }
            }
        } _: { problem(&$0) }
    }

    static func problem(_ reader: inout WireReader) -> String? {
        guard let kind = reader.number(UInt8.self), let field = reader.number(UInt8.self), let op = reader.number(UInt8.self),
              let value = reader.text(), let number = reader.number(UInt32.self) else { return nil }
        let name = CustomRuleField.allCases[Int(field)].title, limit = Int(number)
        switch kind {
        case 0: return nil
        case 1: return tr("Rule needs a title")
        case 2: return tr("Rule needs at least one condition")
        case 3: return tr("More than \(limit) conditions")
        case 4: return tr("\(name): no value")
        case 5: return tr("\(name) cannot use “\(CustomRuleOperator.allCases[Int(op)].title)”")
        case 6: return tr("\(name): empty value")
        case 7: return tr("\(name): value longer than \(limit) characters")
        case 8: return tr("\(name): “between” needs one upper bound per lower bound")
        case 9: return tr("\(name): empty upper bound")
        case 10: return tr("\(name): “\(value)” is not a number")
        default: return tr("\(name): “\(value)” is not a valid CIDR")
        }
    }
}


public struct CustomAlertRule: Sendable, Encodable, Hashable, Identifiable {
    public enum MatchMode: String, Sendable, Codable, Hashable, CaseIterable {
        case all, any
        public var title: String { self == .all ? tr("All conditions") : tr("Any condition") }
    }

    public var id: UUID
    public var title: String
    public var notes: String
    public var isEnabled: Bool
    public var severity: AlertSeverity
    public var matchMode: MatchMode
    public var clauses: [CustomRuleClause]
    public var sigmaID: String?
    public var createdAt: Date
    public var hitCount: Int
    public var lastHitAt: Date?

    public init(id: UUID = UUID(), title: String, notes: String = "", isEnabled: Bool = true,
                severity: AlertSeverity = .warning, matchMode: CustomAlertRule.MatchMode = .all,
                clauses: [CustomRuleClause], sigmaID: String? = nil, createdAt: Date = Date(),
                hitCount: Int = 0, lastHitAt: Date? = nil) {
        self.id = id; self.title = title; self.notes = notes; self.isEnabled = isEnabled
        self.severity = severity; self.matchMode = matchMode; self.clauses = clauses
        self.sigmaID = sigmaID; self.createdAt = createdAt; self.hitCount = hitCount; self.lastHitAt = lastHitAt
    }

    public static let maxTitleLength = 120

    public func validationProblem() -> String? {
        CustomRuleClause.problem(hasTitle: !title.trimmingCharacters(in: .whitespaces).isEmpty, clauses)
    }

    func withChoices(of other: CustomAlertRule) -> CustomAlertRule {
        var rule = self
        (rule.severity, rule.matchMode, rule.isEnabled) = (other.severity, other.matchMode, other.isEnabled)
        for (place, clause) in zip(rule.clauses.indices, other.clauses) { (rule.clauses[place].field, rule.clauses[place].op) = (clause.field, clause.op) }
        return rule
    }

    public func validate() throws {
        if let problem = validationProblem() { throw CustomRuleProblem(problem) }
    }

    public var phrase: String {
        let tests = clauses.map { "\($0.field.title) \($0.op.title) \($0.values.joined(separator: "/"))" }
        guard let first = tests.first else { return "" }
        return tests.dropFirst().reduce(first) { matchMode == .all ? tr("\($0) and \($1)") : tr("\($0) or \($1)") }
    }
}


public struct CustomAlert: Sendable, Codable, Hashable, Identifiable {
    public var id: String { "custom|\(ruleID.uuidString)|\(entity)" }
    public var ruleID: UUID
    public var ruleTitle: String
    public var severity: AlertSeverity
    public var message: String
    public var entity: String
    public var appNames: [String]
    public var occurredAt: Date

    public init(rule: CustomAlertRule, entity: String, appNames: [String], message: String, occurredAt: Date) {
        self.ruleID = rule.id; self.ruleTitle = rule.title; self.severity = rule.severity
        self.entity = entity; self.appNames = appNames; self.message = message; self.occurredAt = occurredAt
    }
}


public enum CustomRuleValue {
    public static func values(for field: CustomRuleField, connection: Connection, extras: [String: String] = [:]) -> [String] {
        var out: [String] = []
        switch field {
        case .remoteIP: out.append(connection.endpoint.ip)
        case .remotePort: out.append(String(connection.endpoint.port))
        case .processName: out.append(connection.app.name)
        case .domainOrSNI: if let host = connection.endpoint.host, !host.isEmpty { out.append(host) }
        case .protocol: out.append(connection.endpoint.transport.wireProtocol.rawValue)
        case .direction: out.append(connection.direction == .outgoing ? "out" : "in")
        case .sizeBytes: out.append(String(connection.bytesSent &+ connection.bytesReceived))
        case .ja3: break
        }
        if let extra = extras[field.rawValue], !extra.isEmpty { out.append(extra) }
        return out
    }
}

extension CustomRuleClause {
    public func matches(_ connection: Connection, extras: [String: String] = [:]) -> Bool {
        CustomRuleCore([(true, .all, [self])]).first(for: connection, extras: extras) != nil
    }
}

extension CustomAlertRule {
    public func matches(_ connection: Connection, extras: [String: String] = [:]) -> Bool {
        CustomRuleCore([(true, matchMode, clauses)]).first(for: connection, extras: extras) != nil
    }
}


public struct CustomAlertRuleSet: Sendable {
    public static let maxRules = 256

    public private(set) var rules: [CustomAlertRule]
    public private(set) var rejected: [String] = []
    private var core = CustomRuleCore([])

    public init(_ rules: [CustomAlertRule] = [], unread: [String] = []) {
        var kept: [CustomAlertRule] = [], dropped = unread
        for rule in rules {
            if kept.count >= Self.maxRules { dropped.append(tr("\(rule.title): rule limit (\(Self.maxRules)) reached")); continue }
            if let problem = rule.validationProblem() { dropped.append("\(rule.title): \(problem)"); continue }
            kept.append(rule)
        }
        self.rules = kept; self.rejected = dropped
        load()
    }

    private mutating func load() { core = CustomRuleCore(rules.map { ($0.isEnabled, $0.matchMode, $0.clauses) }) }

    @discardableResult public mutating func add(_ rule: CustomAlertRule) throws -> CustomAlertRule {
        try check(rule, beside: size)
        rules.append(rule)
        load()
        return rule
    }

    public mutating func add(contentsOf new: [CustomAlertRule]) -> (added: Int, refused: [String]) {
        var refused: [String] = [], added = 0, size = size
        for (place, rule) in new.enumerated() {
            if containsEquivalent(of: rule) { refused.append(tr("\(rule.title): already present")); continue }
            if rules.count >= Self.maxRules {
                refused.append(tr("\(rule.title): rule limit (\(Self.maxRules)) reached"))
                if new.count - place > 1 { refused.append(tr("and \(new.count - place - 1) more")) }
                break
            }
            do {
                try check(rule, beside: size)
                rules.append(rule)
                size += CustomAlertRuleJSON.size(of: rule); added += 1
            } catch { refused.append("\(rule.title): \(error.reason)") }
        }
        load()
        return (added, refused)
    }

    private var size: Int { rules.reduce(0) { $0 + CustomAlertRuleJSON.size(of: $1) } }

    private func check(_ rule: CustomAlertRule, beside size: Int) throws(CustomRuleProblem) {
        if rules.count >= Self.maxRules { throw CustomRuleProblem(tr("rule limit (\(Self.maxRules)) reached")) }
        if let problem = rule.validationProblem() { throw CustomRuleProblem(problem) }
        if size + CustomAlertRuleJSON.size(of: rule) > CustomAlertRuleJSON.maxTotal { throw CustomAlertRuleJSON.tooLarge(CustomAlertRuleJSON.maxTotal) }
    }

    public mutating func replace(_ rule: CustomAlertRule) throws {
        guard let index = rules.firstIndex(where: { $0.id == rule.id }) else {
            throw CustomRuleProblem(tr("rule not found"))
        }
        try rule.validate()
        let old = CustomAlertRuleJSON.size(of: rules[index]), new = CustomAlertRuleJSON.size(of: rule.withChoices(of: rules[index]))
        if new > old, size - old + new > CustomAlertRuleJSON.maxTotal { throw CustomAlertRuleJSON.tooLarge(CustomAlertRuleJSON.maxTotal) }
        var edited = rules[index]
        edited.title = rule.title; edited.notes = rule.notes; edited.severity = rule.severity
        edited.matchMode = rule.matchMode; edited.clauses = rule.clauses; edited.sigmaID = rule.sigmaID
        rules[index] = edited
        load()
    }

    public func containsEquivalent(of rule: CustomAlertRule) -> Bool {
        rules.contains { existing in
            existing.id == rule.id
                || (existing.sigmaID != nil && existing.sigmaID == rule.sigmaID && existing.clauses == rule.clauses)
        }
    }

    @discardableResult public mutating func remove(id: UUID) -> Bool {
        guard let index = rules.firstIndex(where: { $0.id == id }) else { return false }
        rules.remove(at: index)
        load()
        return true
    }

    @discardableResult public mutating func setEnabled(_ id: UUID, _ enabled: Bool) -> Bool {
        guard let index = rules.firstIndex(where: { $0.id == id }) else { return false }
        rules[index].isEnabled = enabled
        load()
        return true
    }

    public func firstMatch(for connection: Connection, extras: [String: String] = [:]) -> CustomAlertRule? {
        core.first(for: connection, extras: extras).map { rules[$0] }
    }

    public mutating func alerts(for connections: [Connection], extras: [String: String] = [:]) -> [CustomAlert] {
        var byID: [String: CustomAlert] = [:]
        for connection in connections {
            guard let rule = firstMatch(for: connection, extras: extras) else { continue }
            recordHit(ruleID: rule.id, at: connection.lastSeen)
            let alert = CustomAlert(rule: rule, entity: connection.endpoint.displayHost, appNames: [connection.app.name],
                                    message: "\(rule.title): \(connection.app.name) → \(connection.endpoint.displayHost) (\(Localization.inEnglish { rule.phrase }))",
                                    occurredAt: connection.lastSeen)
            if let existing = byID[alert.id], existing.occurredAt > alert.occurredAt { continue }
            byID[alert.id] = alert
        }
        return byID.values.sorted { ($0.severity, $0.occurredAt, $0.id) > ($1.severity, $1.occurredAt, $1.id) }
    }

    public mutating func recordHit(ruleID: UUID, at date: Date) {
        guard let index = rules.firstIndex(where: { $0.id == ruleID }) else { return }
        rules[index].hitCount += 1
        rules[index].lastHitAt = max(rules[index].lastHitAt ?? date, date)
    }
}


public enum CustomRuleFile {
    static func tooLarge(_ limit: Int) -> CustomRuleProblem { CustomRuleProblem(tr("The file is larger than \(limit >> 20) MB.")) }
    static var notText: CustomRuleProblem { CustomRuleProblem(tr("The file is not UTF-8 text.")) }
    static var empty: CustomRuleProblem { CustomRuleProblem(tr("empty file")) }

    public static func text(_ data: Data, upTo limit: Int) throws(CustomRuleProblem) -> String {
        guard data.count <= limit else { throw tooLarge(limit) }
        guard let text = String(validating: data.starts(with: [0xEF, 0xBB, 0xBF]) ? data.dropFirst(3) : data, as: UTF8.self) else { throw notText }
        guard text.contains(where: { !$0.isWhitespace }) else { throw empty }
        return text
    }
}


public enum CustomAlertRuleJSON {
    public static let formatName = "engf.customAlertRules"
    public static let version = 1
    public static let maxTotal = 8 << 20, maxBytes = 32 << 20
    static let maxRead = 1_024

    private enum Read {
        case rules([CustomAlertRule], dropped: [String])
        case refused(String)

        init?(_ reader: inout WireReader) {
            switch reader.number(UInt8.self) {
            case 0:
                guard let rules = reader.list({ CustomAlertRule(&$0) }), var dropped = reader.list({ reader -> String? in
                    guard let number = reader.number(UInt32.self), let title = reader.optionalText(), let place = reader.text() else { return nil }
                    return tr("Rule \(title.map { String($0.prefix(CustomAlertRule.maxTitleLength)) } ?? String(number)): \(place.isEmpty ? tr("not a JSON object") : Self.unreadable(place))")
                }), let hasMore = reader.flag() else { return nil }
                if hasMore { dropped.append(tr("the file has more than \(maxRead) rules")) }
                self = .rules(rules, dropped: dropped)
            case 1: self = .refused(Self.unreadable(reader.text() ?? ""))
            case 2: self = .refused(tr("not a \(formatName) file"))
            case 3: self = .refused(tr("unsupported format version \(reader.number(Int64.self) ?? 0)"))
            default: return nil
            }
        }

        private static func unreadable(_ place: String) -> String { place.isEmpty ? tr("This is not valid JSON.") : tr("unreadable JSON: \(place)") }
    }

    private static func read(_ text: String) -> Read? {
        Tool.customRulesRead.read(room: text.utf8.count + 1024, { $0.exactText(text) }, Read.init)
    }

    public static func saved(_ text: String) throws -> CustomAlertRuleSet {
        guard case .rules(let rules, let dropped) = read(text) else { throw SavedModel.Unreadable() }
        return CustomAlertRuleSet(rules, unread: dropped)
    }

    static func tooLarge(_ limit: Int) -> CustomRuleProblem { CustomRuleProblem(tr("the custom rules together are larger than \(limit >> 20) MB")) }

    static func size(of rule: CustomAlertRule) -> Int { (try? exportRules([rule]).utf8.count) ?? .max / 512 }

    public static func file(_ rules: [CustomAlertRule]) throws -> String {
        let text = try exportRules(rules)
        guard text.utf8.count <= maxBytes else { throw tooLarge(maxBytes) }
        return text
    }

    public static func exportRules(_ rules: [CustomAlertRule]) throws -> String {
        let text = Tool.customRulesWrite.bytes(room: 4 << 10) { $0.list(rules) { $1.write(to: &$0) } }
        guard !text.isEmpty else { throw SavedModel.Unreadable() }
        return String(decoding: text, as: UTF8.self)
    }

    public static func importRules(_ text: String, upTo limit: Int = .max) -> (rules: [CustomAlertRule], dropped: [String]) {
        guard text.utf8.count <= limit else { return ([], [CustomRuleFile.tooLarge(limit).reason]) }
        guard text.contains(where: { !$0.isWhitespace }) else { return ([], [CustomRuleFile.empty.reason]) }
        switch read(text) {
        case .rules(let rules, let dropped): return (rules, dropped)
        case .refused(let why): return ([], [why])
        case nil: return ([], [tr("This is not valid JSON.")])
        }
    }
}
