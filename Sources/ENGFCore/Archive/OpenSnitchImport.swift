import Foundation

public enum OpenSnitchImport {
    public static let maxRules = 2_000
    public static let maxBytes = 5 * 1024 * 1024

    public struct Skipped: Sendable, Equatable {
        public let name: String
        public let reason: String
    }

    public struct Result: Sendable, Equatable {
        public var rules: [Rule]
        public var skipped: [Skipped]
    }

    private struct Document: Decodable {
        var name: String?
        var description: String?
        var enabled: Bool?
        var precedence: Bool?
        var action: String?
        var duration: String?
        var `operator`: Operator?
    }

    private struct Operator: Decodable {
        var type: String?
        var operand: String?
        var data: String?
        var list: [Operator]?
    }

    public static func convert(_ documents: [Data], groupID: UUID, now: Date = Date()) -> Result {
        var result = Result(rules: [], skipped: [])
        for data in documents {
            guard data.count <= maxBytes else { result.skipped.append(Skipped(name: "A file", reason: "too large")); continue }
            guard let parsed = decode(data) else { result.skipped.append(Skipped(name: "A file", reason: "not an OpenSnitch rule file")); continue }
            for document in parsed {
                guard result.rules.count < maxRules else {
                    result.skipped.append(Skipped(name: document.name ?? "A rule", reason: "more than \(maxRules) rules"))
                    continue
                }
                switch rule(from: document, groupID: groupID, order: result.rules.count, now: now) {
                case .success(let rule): result.rules.append(rule)
                case .failure(let problem): result.skipped.append(Skipped(name: document.name ?? "A rule", reason: problem.reason))
                }
            }
        }
        return result
    }

    private static func decode(_ data: Data) -> [Document]? {
        let decoder = JSONDecoder()
        if let one = try? decoder.decode(Document.self, from: data), one.action != nil, one.operator != nil { return [one] }
        if let many = try? decoder.decode([Document].self, from: data), !many.isEmpty, many.allSatisfy({ $0.action != nil }) { return many }
        return nil
    }

    private struct Problem: Error { let reason: String }

    private static func rule(from document: Document, groupID: UUID, order: Int, now: Date) -> Swift.Result<Rule, Problem> {
        let action: RuleAction
        switch document.action?.lowercased() {
        case "allow": action = .allow
        case "deny", "reject": action = .deny
        default: return .failure(Problem(reason: "unknown action"))
        }
        if let duration = document.duration, duration != "always", !duration.isEmpty {
            return .failure(Problem(reason: "temporary rule (\(String(duration.prefix(20))))"))
        }
        guard let root = document.operator else { return .failure(Problem(reason: "no condition")) }
        var condition = RuleCondition()
        var touched: Set<String> = []
        for leaf in leaves(of: root) {
            if let problem = apply(leaf, to: &condition, touched: &touched) { return .failure(problem) }
        }
        if condition.app == .any, condition.server == .any, condition.port == .any, condition.transport == .any {
            return .failure(Problem(reason: "would match every application and every server"))
        }
        let name = String((document.name ?? "").prefix(120))
        let rule = Rule(name: name, notes: String((document.description ?? "").prefix(500)), action: action, condition: condition,
                        isEnabled: document.enabled ?? true, createdAt: now, groupID: groupID, sortOrder: order,
                        isPriority: false, isUnapproved: true)
        if let issue = RuleValidator.validate(rule).first { return .failure(Problem(reason: issue)) }
        return .success(rule)
    }

    private static func leaves(of op: Operator, depth: Int = 0) -> [Operator] {
        guard (op.type == "list" || op.operand == "list"), let list = op.list, depth < 4 else { return [op] }
        return list.flatMap { leaves(of: $0, depth: depth + 1) }
    }

    private static func apply(_ op: Operator, to condition: inout RuleCondition, touched: inout Set<String>) -> Problem? {
        let operand = op.operand ?? ""
        let data = (op.data ?? "").trimmingCharacters(in: .whitespaces)
        let type = op.type ?? "simple"
        func claim(_ field: String) -> Problem? {
            touched.insert(field).inserted ? nil : Problem(reason: "two conditions on the \(field)")
        }
        switch operand {
        case "true":
            return nil
        case "dest.host":
            if let p = claim("server") { return p }
            switch type {
            case "simple": condition.server = .host(data.lowercased())
            case "regexp":
                guard HostRegex.isValid(data) else { return Problem(reason: "host pattern not understood") }
                condition.server = .regex(".*(?:\(data)).*")
            default: return Problem(reason: "unsupported \(type) match on the host")
            }
        case "dest.ip", "dest.network":
            if let p = claim("server") { return p }
            guard type == "simple" || type == "network", let cidr = CIDR(data) else { return Problem(reason: "address or network not understood") }
            condition.server = .cidr(cidr)
        case "dest.port":
            if let p = claim("port") { return p }
            guard type == "simple", let port = UInt16(data), port != 0 else { return Problem(reason: "port not understood") }
            condition.port = .single(port)
        case "protocol":
            if let p = claim("protocol") { return p }
            var name = data.lowercased()
            if name.hasSuffix("6") { name.removeLast() }
            guard type == "simple", let transport = TransportMatcher(rawValue: name), transport != .any else {
                return Problem(reason: "protocol \(String(data.prefix(12))) not supported")
            }
            condition.transport = transport
        default:
            return Problem(reason: "uses \(String(operand.prefix(40))), which a Mac does not have")
        }
        return nil
    }
}
