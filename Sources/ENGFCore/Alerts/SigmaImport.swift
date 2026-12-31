import Foundation

public struct SigmaImportResult: Sendable, Hashable {
    public var rules: [CustomAlertRule]
    public var warnings: [String]
    public init(rules: [CustomAlertRule] = [], warnings: [String] = []) {
        self.rules = rules; self.warnings = warnings
    }
}

public enum SigmaImportError: Error, CustomStringConvertible, Hashable {
    case notARule(String)
    case malformed(line: Int, reason: String)
    case unreadable(String)

    public var description: String {
        switch self {
        case let .unreadable(why): why
        case let .notARule(why): tr("not a Sigma rule: \(why)")
        case let .malformed(line, reason): tr("malformed YAML at line \(line): \(reason)")
        }
    }
}

public enum SigmaImport {
    public static let maxBytes = 2_097_152

    public static func convertFile(_ file: some Collection<UInt8>) throws(SigmaImportError) -> [SigmaImportResult] {
        var reader = WireReader(Tool.sigma.bytes(room: 1 << 16) { $0.raw(file) })
        let kind: UInt8? = reader.number()
        switch kind {
        case 0: break
        case 1: throw .unreadable(CustomRuleFile.tooLarge(maxBytes).reason)
        case 2: throw .unreadable(CustomRuleFile.notText.reason)
        case 3: throw .unreadable(CustomRuleFile.empty.reason)
        case 5:
            guard let line = reader.number(UInt32.self), let reason = malformed(&reader) else { fallthrough }
            throw .malformed(line: Int(line), reason: reason)
        default: throw .notARule(tr("empty document"))
        }
        var results = reader.list(result) ?? []
        if reader.flag() == true { results.append(SigmaImportResult(warnings: [tr("the file has more than \(CustomAlertRuleJSON.maxRead) rules")])) }
        return results
    }

    private static func result(_ reader: inout WireReader) -> SigmaImportResult? {
        guard let title = reader.optionalText(), let id = reader.optionalText(), let severity = reader.number(UInt8.self), let isRefused = reader.flag() else { return nil }
        let name = String((title ?? stored("Sigma rule")).prefix(CustomAlertRule.maxTitleLength))
        var warnings: [String] = []
        if isRefused {
            guard let why = refused(&reader) else { return nil }
            warnings = ["\(name): \(why)"]
        }
        let rules = reader.list { $0.list(clause) }
        return rules.map { rules in
            SigmaImportResult(rules: rules.map {
                CustomAlertRule(title: name, notes: stored("Imported from Sigma"), severity: [.info, .warning, .critical][Int(severity)], clauses: $0, sigmaID: id)
            }, warnings: warnings)
        }
    }

    private static func clause(_ reader: inout WireReader) -> CustomRuleClause? {
        guard let field = reader.number(UInt8.self), let op = reader.number(UInt8.self), let values = reader.list({ $0.text() }) else { return nil }
        return CustomRuleClause(field: CustomRuleField.allCases[Int(field)], op: CustomRuleOperator.allCases[Int(op)], values: values)
    }

    private static func refused(_ reader: inout WireReader) -> String? {
        guard let kind = reader.number(UInt8.self), let texts = reader.list({ $0.text() }), let number = reader.number(UInt32.self) else { return nil }
        let first = texts.first ?? "", second = texts.dropFirst().first ?? "", limit = Int(number)
        switch kind {
        case 0: return tr("no detection block: nothing to import")
        case 1: return tr("no detection.condition: nothing to import")
        case 2: return tr("the condition is longer than \(limit) characters, nothing was imported")
        case 3: return tr("“\(first)” is not supported")
        case 4: return tr("condition “\(first)”: aggregation (count/near) is not supported")
        case 5: return tr("condition “\(first)”: “not” is not supported")
        case 6: return tr("condition “\(first)” is not understood")
        case 7: return tr("\(first): named by the condition but missing from detection")
        case 8: return tr("it would take more than \(limit) rules or 2 MB")
        case 9: return tr("More than \(limit) conditions")
        case 10: return tr("\(first): not a field→value map")
        case 11: return tr("\(first): field “\(second)” has no eNGF flow equivalent")
        case 12: return tr("\(first): modifier “|\(second)” on “\(texts.last ?? "")” is not supported")
        case 13: return tr("\(first): “\(second)” carries no value")
        case 14: return tr("\(first): wildcards as in “\(second)” are not supported")
        case 16: return tr("\(first): a backslash before * or ?, as in “\(second)”, is not supported")
        case 17: return tr("\(first): “\(second)” asks for more than the name of a program, and eNGF records only that")
        case 18: return tr("\(first): “\(second)” is never what eNGF records in this field")
        case 19: return tr("\(first): “\(second)” begins or ends with a space, which is not supported")
        case 20: return tr("“\(first)” in the same file uses this rule, and is not supported")
        case 21: return tr("it is about programs in “\(first)”, not about connections")
        case 22: return malformed(&reader).map { SigmaImportError.malformed(line: limit, reason: $0).description }
        default: return CustomRuleClause.problem(&reader).map { "\(first): \($0)" }
        }
    }

    private static func malformed(_ reader: inout WireReader) -> String? {
        guard let kind = reader.number(UInt8.self), let texts = reader.list({ $0.text() }), let number = reader.number(UInt32.self) else { return nil }
        let text = texts.first ?? "", limit = Int(number)
        switch kind {
        case 0: return tr("the line is longer than \(limit) characters")
        case 1: return tr("a rule has more than \(limit) lines")
        case 2: return tr("the file has more than \(limit) rules")
        case 3: return tr("nested too deeply")
        case 4: return tr("anchors, aliases and tags are not supported")
        case 5: return tr("flow mappings ({a: b}) are not supported")
        case 6: return tr("a list in brackets may only hold values, on one line")
        case 7: return tr("quotes that do not end with the value")
        case 8: return tr("“\(text)” is not a known escape")
        case 9: return tr("“\(text)” is there twice")
        case 10: return tr("unexpected indentation around “\(text)”")
        default: return tr("expected “key: value”, found “\(text)”")
        }
    }
}
