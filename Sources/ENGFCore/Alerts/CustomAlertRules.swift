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
    public var title: String {
        switch self {
        case .remoteIP: "Remote IP"; case .remotePort: "Remote port"; case .processName: "Process"
        case .domainOrSNI: "Domain / SNI"; case .protocol: "Protocol"; case .direction: "Direction"
        case .sizeBytes: "Size"; case .ja3: "JA3"
        }
    }
    public var isNumeric: Bool { self == .remotePort || self == .sizeBytes }
}

public enum CustomRuleOperator: String, Sendable, Codable, CaseIterable, Hashable {
    case equals, notEquals, contains, startsWith, endsWith, domainSuffix
    case cidr, greaterThan, lessThan, between

    public var title: String {
        switch self {
        case .equals: "="; case .notEquals: "≠"; case .contains: "contains"; case .startsWith: "starts with"
        case .endsWith: "ends with"; case .domainSuffix: "in domain"; case .cidr: "in CIDR"
        case .greaterThan: ">"; case .lessThan: "<"; case .between: "between"
        }
    }
    public var takesUpperBound: Bool { self == .between }

    public static func supported(for field: CustomRuleField) -> [CustomRuleOperator] {
        switch field {
        case .remoteIP: [.equals, .notEquals, .contains, .cidr]
        case .remotePort: [.equals, .notEquals, .greaterThan, .lessThan, .between]
        case .processName: [.equals, .notEquals, .contains, .startsWith, .endsWith]
        case .domainOrSNI: [.equals, .notEquals, .contains, .startsWith, .endsWith, .domainSuffix]
        case .protocol: [.equals, .notEquals]
        case .direction: [.equals, .notEquals]
        case .sizeBytes: [.equals, .greaterThan, .lessThan, .between]
        case .ja3: [.equals, .notEquals, .contains, .startsWith, .endsWith]
        }
    }
}

public struct CustomRuleProblem: Error, Sendable, Hashable, CustomStringConvertible {
    public let reason: String
    public init(_ reason: String) { self.reason = reason }
    public var description: String { reason }
}


public struct CustomRuleClause: Sendable, Hashable, Codable {
    public var field: CustomRuleField
    public var op: CustomRuleOperator
    public var values: [String]
    public var upperValues: [String]

    public init(field: CustomRuleField, op: CustomRuleOperator, values: [String], upperValues: [String] = []) {
        self.field = field; self.op = op
        self.values = values.map { $0.trimmingCharacters(in: .whitespaces) }
        self.upperValues = upperValues.map { $0.trimmingCharacters(in: .whitespaces) }
    }

    public static let maxValueLength = 200

    public func validationProblem() -> String? {
        guard !values.isEmpty else { return "\(field.title): no value" }
        if !CustomRuleOperator.supported(for: field).contains(op) {
            return "\(field.title) cannot use “\(op.title)”"
        }
        for v in values where v.isEmpty { return "\(field.title): empty value" }
        for v in values where v.count > Self.maxValueLength { return "\(field.title): value longer than \(Self.maxValueLength) characters" }
        if op.takesUpperBound {
            guard upperValues.count == values.count else { return "\(field.title): “between” needs one upper bound per lower bound" }
            for v in upperValues where v.isEmpty { return "\(field.title): empty upper bound" }
        }
        for v in values + (op.takesUpperBound ? upperValues : []) {
            if field.isNumeric, Int64(v) == nil { return "\(field.title): “\(v)” is not a number" }
            if op == .cidr, CIDR(v) == nil { return "\(field.title): “\(v)” is not a valid CIDR" }
        }
        return nil
    }

    private enum CodingKeys: String, CodingKey { case field, op, values, upperValues }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(field: try c.decode(CustomRuleField.self, forKey: .field),
                  op: try c.decode(CustomRuleOperator.self, forKey: .op),
                  values: try c.decodeIfPresent([String].self, forKey: .values) ?? [],
                  upperValues: try c.decodeIfPresent([String].self, forKey: .upperValues) ?? [])
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(field, forKey: .field); try c.encode(op, forKey: .op); try c.encode(values, forKey: .values)
        try c.encodeIfPresent(upperValues.isEmpty ? nil : upperValues, forKey: .upperValues)
    }
}


public struct CustomAlertRule: Sendable, Codable, Hashable, Identifiable {
    public enum MatchMode: String, Sendable, Codable, Hashable, CaseIterable {
        case all, any
        public var title: String { self == .all ? "All conditions" : "Any condition" }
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

    public static let maxClauses = 16
    public static let maxTitleLength = 120

    public func validationProblem() -> String? {
        let trimmed = title.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return "Rule needs a title" }
        if clauses.isEmpty { return "Rule needs at least one condition" }
        if clauses.count > Self.maxClauses { return "More than \(Self.maxClauses) conditions" }
        for clause in clauses { if let problem = clause.validationProblem() { return problem } }
        return nil
    }

    public func validate() throws {
        if let problem = validationProblem() { throw CustomRuleProblem(problem) }
    }

    public var phrase: String {
        let joiner = matchMode == .all ? " and " : " or "
        return clauses.map { "\($0.field.title) \($0.op.title) \($0.values.joined(separator: "/"))" }
            .joined(separator: joiner)
    }

    private enum CodingKeys: String, CodingKey {
        case id, title, notes, isEnabled, severity, matchMode, clauses, sigmaID, createdAt, hitCount, lastHitAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID(),
                  title: try c.decode(String.self, forKey: .title),
                  notes: try c.decodeIfPresent(String.self, forKey: .notes) ?? "",
                  isEnabled: try c.decodeIfPresent(Bool.self, forKey: .isEnabled) ?? true,
                  severity: try c.decodeIfPresent(AlertSeverity.self, forKey: .severity) ?? .warning,
                  matchMode: try c.decodeIfPresent(MatchMode.self, forKey: .matchMode) ?? .all,
                  clauses: try c.decode([CustomRuleClause].self, forKey: .clauses),
                  sigmaID: try c.decodeIfPresent(String.self, forKey: .sigmaID),
                  createdAt: try c.decodeIfPresent(Date.self, forKey: .createdAt) ?? Date(timeIntervalSince1970: 0),
                  hitCount: try c.decodeIfPresent(Int.self, forKey: .hitCount) ?? 0,
                  lastHitAt: try c.decodeIfPresent(Date.self, forKey: .lastHitAt))
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id); try c.encode(title, forKey: .title); try c.encode(notes, forKey: .notes)
        try c.encode(isEnabled, forKey: .isEnabled); try c.encode(severity, forKey: .severity)
        try c.encode(matchMode, forKey: .matchMode); try c.encode(clauses, forKey: .clauses)
        try c.encodeIfPresent(sigmaID, forKey: .sigmaID); try c.encode(createdAt, forKey: .createdAt)
        try c.encode(hitCount, forKey: .hitCount); try c.encodeIfPresent(lastHitAt, forKey: .lastHitAt)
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

    static func normalizeDirection(_ value: String) -> String {
        let v = value.lowercased()
        if v.hasPrefix("out") { return "out" }
        if v.hasPrefix("in") { return "in" }
        return v
    }
}

extension CustomRuleClause {
    public func matches(_ connection: Connection, extras: [String: String] = [:]) -> Bool {
        let candidates = CustomRuleValue.values(for: field, connection: connection, extras: extras)
        guard !candidates.isEmpty else { return false }
        if op == .notEquals {
            return !values.contains { want in Self.equalOperator(field: field).matchesOne(want, upper: nil, candidates: candidates) }
        }
        for (index, want) in values.enumerated() {
            if matchesOne(want, upper: index < upperValues.count ? upperValues[index] : nil, candidates: candidates) { return true }
        }
        return false
    }

    private static func equalOperator(field: CustomRuleField) -> CustomRuleClause {
        CustomRuleClause(field: field, op: .equals, values: [])
    }

    private func matchesOne(_ want: String, upper: String?, candidates: [String]) -> Bool {
        for raw in candidates {
            let candidate = raw.trimmingCharacters(in: .whitespaces)
            switch op {
            case .equals, .notEquals:
                let a = field == .direction ? CustomRuleValue.normalizeDirection(candidate) : candidate.lowercased()
                let b = field == .direction ? CustomRuleValue.normalizeDirection(want) : want.lowercased()
                if op == .equals ? a == b : a != b { return true }
            case .contains:
                if candidate.lowercased().contains(want.lowercased()) { return true }
            case .startsWith:
                if candidate.lowercased().hasPrefix(want.lowercased()) { return true }
            case .endsWith:
                if candidate.lowercased().hasSuffix(want.lowercased()) { return true }
            case .domainSuffix:
                if DomainName.matches(host: candidate, domain: want) { return true }
            case .cidr:
                guard let address = IPAddress(candidate), let range = CIDR(want) else { continue }
                if range.contains(address) { return true }
            case .greaterThan, .lessThan, .between:
                guard let actual = Int64(candidate), let low = Int64(want) else { continue }
                switch op {
                case .greaterThan: if actual > low { return true }
                case .lessThan: if actual < low { return true }
                case .between:
                    guard let high = upper.flatMap(Int64.init) else { return false }
                    if actual >= min(low, high) && actual <= max(low, high) { return true }
                default: continue
                }
            }
        }
        return false
    }
}

extension CustomAlertRule {
    public func matches(_ connection: Connection, extras: [String: String] = [:]) -> Bool {
        guard !clauses.isEmpty else { return false }
        switch matchMode {
        case .all: return clauses.allSatisfy { $0.matches(connection, extras: extras) }
        case .any: return clauses.contains { $0.matches(connection, extras: extras) }
        }
    }
}


public struct CustomAlertRuleSet: Sendable {
    public static let maxRules = 256

    public private(set) var rules: [CustomAlertRule]
    public private(set) var rejected: [String] = []

    public init(_ rules: [CustomAlertRule] = []) {
        var kept: [CustomAlertRule] = [], dropped: [String] = []
        for rule in rules {
            if kept.count >= Self.maxRules { dropped.append("\(rule.title): rule limit (\(Self.maxRules)) reached"); continue }
            if let problem = rule.validationProblem() { dropped.append("\(rule.title): \(problem)"); continue }
            kept.append(rule)
        }
        self.rules = kept; self.rejected = dropped
    }

    @discardableResult public mutating func add(_ rule: CustomAlertRule) throws -> CustomAlertRule {
        if rules.count >= Self.maxRules { throw CustomRuleProblem("rule limit (\(Self.maxRules)) reached") }
        try rule.validate()
        rules.append(rule)
        return rule
    }

    public mutating func replace(_ rule: CustomAlertRule) throws {
        guard let index = rules.firstIndex(where: { $0.id == rule.id }) else {
            throw CustomRuleProblem("rule not found")
        }
        try rule.validate()
        var edited = rules[index]
        edited.title = rule.title; edited.notes = rule.notes; edited.severity = rule.severity
        edited.matchMode = rule.matchMode; edited.clauses = rule.clauses; edited.sigmaID = rule.sigmaID
        rules[index] = edited
    }

    public func containsEquivalent(of rule: CustomAlertRule) -> Bool {
        rules.contains { existing in
            existing.id == rule.id
                || (existing.sigmaID != nil && existing.sigmaID == rule.sigmaID && existing.clauses == rule.clauses)
        }
    }

    @discardableResult public mutating func remove(id: UUID) -> Bool {
        guard let index = rules.firstIndex(where: { $0.id == id }) else { return false }
        rules.remove(at: index); return true
    }

    @discardableResult public mutating func setEnabled(_ id: UUID, _ enabled: Bool) -> Bool {
        guard let index = rules.firstIndex(where: { $0.id == id }) else { return false }
        rules[index].isEnabled = enabled; return true
    }

    public func firstMatch(for connection: Connection, extras: [String: String] = [:]) -> CustomAlertRule? {
        rules.first { $0.isEnabled && $0.matches(connection, extras: extras) }
    }

    public mutating func alerts(for connections: [Connection], extras: [String: String] = [:]) -> [CustomAlert] {
        var byID: [String: CustomAlert] = [:]
        for connection in connections {
            guard let rule = firstMatch(for: connection, extras: extras) else { continue }
            recordHit(ruleID: rule.id, at: connection.lastSeen)
            let alert = CustomAlert(rule: rule, entity: connection.endpoint.displayHost, appNames: [connection.app.name],
                                    message: "\(rule.title): \(connection.app.name) → \(connection.endpoint.displayHost) (\(rule.phrase))",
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


public enum CustomAlertRuleJSON {
    public static let formatName = "engf.customAlertRules"
    public static let version = 1

    private static func makeEncoder() -> JSONEncoder {
        let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted, .sortedKeys]; e.dateEncodingStrategy = .iso8601
        return e
    }
    private static func makeDecoder() -> JSONDecoder {
        let d = JSONDecoder(); d.dateDecodingStrategy = .iso8601; return d
    }

    private struct Envelope: Codable { let format: String; let version: Int; let rules: [CustomAlertRule] }

    public static func exportRules(_ rules: [CustomAlertRule]) throws -> String {
        let data = try makeEncoder().encode(Envelope(format: formatName, version: version, rules: rules))
        return String(decoding: data, as: UTF8.self)
    }

    public static func importRules(_ text: String) -> (rules: [CustomAlertRule], dropped: [String]) {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return ([], ["empty file"]) }
        let decoder = makeDecoder()
        do {
            if trimmed.hasPrefix("[") {
                return (try decoder.decode([CustomAlertRule].self, from: Data(trimmed.utf8)), [])
            }
            let envelope = try decoder.decode(Envelope.self, from: Data(trimmed.utf8))
            if envelope.format != formatName { return ([], ["not a \(formatName) file"]) }
            if envelope.version > version { return ([], ["unsupported format version \(envelope.version)"]) }
            return (envelope.rules, [])
        } catch {
            return ([], ["unreadable JSON: \(error)"])
        }
    }
}
