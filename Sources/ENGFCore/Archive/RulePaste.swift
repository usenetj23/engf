import Foundation

public enum RulePaste {
    public static let maxBytes = 1_000_000
    public static let maxRules = 500

    public enum Content: Sendable {
        case short([Rule])
        case archive(RulesArchive)
        case ruleFile(RuleFileImport.Result)

        public var rules: [Rule] {
            switch self {
            case .short(let rules): rules
            case .archive(let archive): archive.rules
            case .ruleFile(let file): file.rules
            }
        }

        public var warnings: [String] {
            if case .ruleFile(let file) = self { file.warnings } else { [] }
        }

        public var plainRules: [Rule]? {
            if case .short(let rules) = self { return rules }
            guard rules.count <= RulePaste.maxRules else { return nil }
            if case .ruleFile(let file) = self, file.blocklists.contains(where: { !$0.entries.isEmpty }) { return nil }
            guard rules.allSatisfy(RulePaste.standsAlone) else { return nil }
            return rules.map { var rule = $0; rule.groupID = UUID(); return rule }
        }
    }

    public struct Failure: LocalizedError, Equatable {
        public var message: String
        public var errorDescription: String? { message }
        public init(_ message: String) { self.message = message }
    }

    static func standsAlone(_ rule: Rule) -> Bool {
        if case .group = rule.condition.app { return false }
        if case .group = rule.condition.server { return false }
        if case .group = rule.condition.port { return false }
        return rule.scheduleID == nil && rule.exceptionForBlocklistID == nil
            && rule.extras?.hostGroupID == nil && rule.extras?.appGroupID == nil
    }

    public static func parse(_ text: String, shortRule: ([String: Any]) throws -> Rule) throws -> Content {
        guard text.utf8.count <= maxBytes else { throw Failure("The text is larger than 1 MB.") }
        var data = Data(text.utf8)
        var root = try? JSONSerialization.jsonObject(with: data)
        if root == nil {
            data = Data(text.replacingOccurrences(of: "\u{201C}", with: "\"")
                .replacingOccurrences(of: "\u{201D}", with: "\"").utf8)
            root = try? JSONSerialization.jsonObject(with: data)
        }
        if let list = root as? [Any] { return .short(try shortRules(list, shortRule)) }
        guard let object = root as? [String: Any] else { throw Failure("This is not valid JSON.") }
        if object["version"] != nil { return .archive(try RulesArchive.decode(data)) }
        if object["rules"] != nil { return .ruleFile(try RuleFileImport.parse(data)) }
        return .short(try shortRules([object], shortRule))
    }

    private static func shortRules(_ list: [Any], _ shortRule: ([String: Any]) throws -> Rule) throws -> [Rule] {
        guard !list.isEmpty else { throw Failure("There are no rules in the text.") }
        guard list.count <= maxRules else { throw Failure("Paste at most \(maxRules) rules at a time.") }
        return try list.enumerated().map { index, entry in
            do {
                guard let object = entry as? [String: Any] else { throw Failure("not a JSON object") }
                return try shortRule(object)
            } catch let failure as Failure {
                throw Failure("Rule \(index + 1): \(failure.message)")
            }
        }
    }
}
