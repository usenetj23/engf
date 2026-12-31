import Foundation
@testable import ENGFCore


struct SigmaYAMLTag: Hashable { let key: String; let value: SigmaYAMLNode }

indirect enum SigmaYAMLNode: Hashable {
    case scalar(String)
    case sequence([SigmaYAMLNode])
    case mapping([SigmaYAMLTag])

    var scalarValue: String? { if case let .scalar(s) = self { return s }; return nil }
    var sequenceValue: [SigmaYAMLNode]? { if case let .sequence(items) = self { return items }; return nil }
    var mappingValue: [SigmaYAMLTag]? { if case let .mapping(pairs) = self { return pairs }; return nil }
    var isMapping: Bool { mappingValue != nil }

    subscript(key: String) -> SigmaYAMLNode? {
        mappingValue?.first { $0.key == key }?.value
    }
    var keys: [String] { mappingValue?.map(\.key) ?? [] }

    var scalars: [String] {
        switch self {
        case let .scalar(s): [s]
        case let .sequence(items): items.flatMap(\.scalars)
        case .mapping: []
        }
    }
}

struct SigmaYAMLError: Error, CustomStringConvertible, Hashable {
    let line: Int
    let reason: String
    var description: String { "line \(line): \(reason)" }
}

enum ReferenceSigmaYAML {
    private struct Line { let indent: Int; let text: String; let number: Int; let isItem: Bool }

    static let maxLineLength = 10_000, maxLines = 2_000, maxDocuments = 1_024
    static let maxIndent = 200

    static func parseDocuments(_ text: String) throws -> [SigmaYAMLNode] {
        var documents: [[Line]] = [[]]
        var number = 0
        for raw in text.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n") {
            number += 1
            func refuse(_ reason: String) -> SigmaYAMLError { SigmaYAMLError(line: number, reason: reason) }
            guard raw.utf8.count <= maxLineLength else { throw refuse(tr("the line is longer than \(maxLineLength) characters")) }
            guard documents[documents.count - 1].count < maxLines else { throw refuse(tr("a rule has more than \(maxLines) lines")) }
            guard documents.count <= maxDocuments else { throw refuse(tr("the file has more than \(maxDocuments) rules")) }
            var line = raw.replacingOccurrences(of: "\t", with: "    ")
            line = stripComment(line)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            if trimmed == "---" { if documents.last?.isEmpty == false { documents.append([]) }; continue }
            if trimmed == "..." { continue }
            if trimmed.hasPrefix("&") || trimmed.hasPrefix("*") || trimmed.hasPrefix("!") {
                throw SigmaYAMLError(line: number, reason: tr("anchors, aliases and tags are not supported"))
            }
            let indent = line.prefix(while: { $0 == " " }).count
            guard indent <= maxIndent else { throw SigmaYAMLError(line: number, reason: tr("nested too deeply")) }
            if line.dropFirst(indent).first == "-" {
                let afterDash = line.dropFirst(indent + 1)
                let spaces = afterDash.prefix(while: { $0 == " " }).count
                documents[documents.count - 1].append(
                    Line(indent: indent + 1 + spaces, text: String(afterDash.dropFirst(spaces)), number: number, isItem: true))
                continue
            }
            documents[documents.count - 1].append(Line(indent: indent, text: String(line.dropFirst(indent)), number: number, isItem: false))
        }
        var out: [SigmaYAMLNode] = []
        for doc in documents where !doc.isEmpty {
            var index = 0
            let node = try parseNode(doc, &index, minIndent: 0)
            if index < doc.count {
                throw SigmaYAMLError(line: doc[index].number, reason: tr("unexpected indentation around “\(doc[index].text)”"))
            }
            out.append(node)
        }
        return out
    }

    private static func stripComment(_ line: String) -> String {
        var quote: Character?
        var previousIsSpace = true
        for (offset, ch) in line.enumerated() {
            if let q = quote { if ch == q { quote = nil }; previousIsSpace = false; continue }
            if ch == "'" || ch == "\"" { quote = ch; previousIsSpace = false; continue }
            if ch == "#" && previousIsSpace { return String(line[..<line.index(line.startIndex, offsetBy: offset)]) }
            previousIsSpace = ch == " "
        }
        return line
    }

    private static func parseNode(_ lines: [Line], _ i: inout Int, minIndent: Int) throws -> SigmaYAMLNode {
        guard i < lines.count else { return .scalar("") }
        let line = lines[i]
        if line.indent < minIndent { return .scalar("") }
        if line.isItem { return try parseSequence(lines, &i, indent: line.indent) }
        return try parseMapping(lines, &i, indent: line.indent)
    }

    private static func parseSequence(_ lines: [Line], _ i: inout Int, indent: Int) throws -> SigmaYAMLNode {
        var items: [SigmaYAMLNode] = []
        while i < lines.count, lines[i].isItem, lines[i].indent >= indent {
            if lines[i].indent > indent {
                break
            }
            let item = lines[i]
            guard keyAndRest(item.text) != nil else {
                items.append(.scalar(unquote(item.text)))
                i += 1
                continue
            }
            var pairs: [SigmaYAMLTag] = [try mappingPair(lines, &i, indent: item.indent)]
            while i < lines.count, lines[i].indent == item.indent, !lines[i].isItem {
                pairs.append(try mappingPair(lines, &i, indent: item.indent))
            }
            items.append(.mapping(pairs))
        }
        return .sequence(items)
    }

    private static func parseMapping(_ lines: [Line], _ i: inout Int, indent: Int) throws -> SigmaYAMLNode {
        var pairs: [SigmaYAMLTag] = []
        while i < lines.count, lines[i].indent == indent, !lines[i].isItem {
            pairs.append(try mappingPair(lines, &i, indent: indent))
        }
        return .mapping(pairs)
    }

    private static func mappingPair(_ lines: [Line], _ i: inout Int, indent: Int) throws -> SigmaYAMLTag {
        let line = lines[i]
        guard let (key, rest) = keyAndRest(line.text) else {
            throw SigmaYAMLError(line: line.number, reason: tr("expected “key: value”, found “\(line.text)”"))
        }
        i += 1
        let value: SigmaYAMLNode
        if rest.isEmpty {
            value = try parseNode(lines, &i, minIndent: indent + 1)
        } else if rest.hasPrefix("|") || rest.hasPrefix(">") {
            value = blockScalar(lines, &i, parentIndent: indent, fold: rest.hasPrefix(">"))
        } else {
            value = try inlineValue(rest, line: line.number)
        }
        return SigmaYAMLTag(key: unquote(key), value: value)
    }

    private static func blockScalar(_ lines: [Line], _ i: inout Int, parentIndent: Int, fold: Bool) -> SigmaYAMLNode {
        var parts: [String] = []
        while i < lines.count, lines[i].indent > parentIndent {
            parts.append(lines[i].text)
            i += 1
        }
        return .scalar(parts.joined(separator: fold ? " " : "\n"))
    }

    private static func inlineValue(_ rest: String, line: Int) throws -> SigmaYAMLNode {
        if rest.hasPrefix("&") || rest.hasPrefix("*") || rest.hasPrefix("!") {
            throw SigmaYAMLError(line: line, reason: tr("anchors, aliases and tags are not supported"))
        }
        if rest.hasPrefix("[") && rest.hasSuffix("]") {
            let inner = String(rest.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
            if inner.isEmpty { return .sequence([]) }
            return .sequence(splitFlow(inner).map { .scalar(unquote($0)) })
        }
        if rest.hasPrefix("{") { throw SigmaYAMLError(line: line, reason: tr("flow mappings ({a: b}) are not supported")) }
        return .scalar(unquote(rest))
    }

    private static func keyAndRest(_ text: String) -> (key: String, rest: String)? {
        var quote: Character?
        for (offset, ch) in text.enumerated() {
            if let q = quote { if ch == q { quote = nil }; continue }
            if ch == "'" || ch == "\"" { quote = ch; continue }
            guard ch == ":" else { continue }
            let after = text.index(text.startIndex, offsetBy: offset + 1)
            guard after == text.endIndex || text[after] == " " else { continue }
            let key = String(text[..<text.index(text.startIndex, offsetBy: offset)]).trimmingCharacters(in: .whitespaces)
            let rest = String(text[after...]).trimmingCharacters(in: .whitespaces)
            return key.isEmpty ? nil : (key, rest)
        }
        return nil
    }

    private static func splitFlow(_ inner: String) -> [String] {
        var parts: [String] = [], current = "", depth = 0
        var quote: Character?
        for ch in inner {
            if let q = quote { current.append(ch); if ch == q { quote = nil }; continue }
            if ch == "'" || ch == "\"" { quote = ch; current.append(ch); continue }
            if ch == "[" { depth += 1 }
            if ch == "]" { depth -= 1 }
            if ch == "," && depth == 0 { parts.append(current.trimmingCharacters(in: .whitespaces)); current = ""; continue }
            current.append(ch)
        }
        if !current.trimmingCharacters(in: .whitespaces).isEmpty { parts.append(current.trimmingCharacters(in: .whitespaces)) }
        return parts
    }

    private static func unquote(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespaces)
        guard t.count >= 2 else { return t }
        if t.hasPrefix("'") && t.hasSuffix("'") { return String(t.dropFirst().dropLast()) }
        if t.hasPrefix("\"") && t.hasSuffix("\"") {
            return String(t.dropFirst().dropLast())
                .replacingOccurrences(of: "\\\"", with: "\"")
                .replacingOccurrences(of: "\\\\", with: "\\")
        }
        return t
    }
}

enum ReferenceSigmaImport {
    static let maxRulesPerImport = 64
    static let maxBytes = 2_097_152, maxConditionLength = 1_000

    static let fieldMap: [String: CustomRuleField] = [
        "destinationip": .remoteIP, "destinationipaddress": .remoteIP, "dstip": .remoteIP,
        "sourceip": .remoteIP, "srcip": .remoteIP, "remoteip": .remoteIP,
        "destinationport": .remotePort, "dstport": .remotePort, "port": .remotePort,
        "image": .processName, "processname": .processName, "originalfilename": .processName,
        "filename": .processName,
        "destinationhostname": .domainOrSNI, "destinationhost": .domainOrSNI, "domain": .domainOrSNI,
        "hostname": .domainOrSNI, "host": .domainOrSNI, "queryname": .domainOrSNI, "sni": .domainOrSNI,
        "tlsservername": .domainOrSNI, "dnsquery": .domainOrSNI,
        "protocol": .protocol, "ipprotocol": .protocol, "networkprotocol": .protocol,
        "ja3": .ja3, "tlsja3": .ja3,
    ]

    static let modifierMap: [String: CustomRuleOperator] = [
        "contains": .contains, "startswith": .startsWith, "endswith": .endsWith,
        "cidr": .cidr, "gt": .greaterThan, "lt": .lessThan,
    ]

    static let levelMap: [String: AlertSeverity] = [
        "critical": .critical, "high": .warning, "medium": .warning, "low": .info, "informational": .info,
    ]

    static func normalize(_ name: String) -> String {
        var out = ""
        for ch in name.lowercased() where ch.isLetter || ch.isNumber { out.append(ch) }
        return out
    }

    static func convert(_ text: String) throws -> SigmaImportResult {
        let documents = try parseAll(text)
        return convertDocument(documents[0])
    }

    static func convertFile(_ text: String) throws -> [SigmaImportResult] {
        let documents = try parseAll(text)
        var results: [SigmaImportResult] = [], count = 0
        for (place, document) in documents.enumerated() {
            results.append(convertDocument(document))
            count += results[place].rules.count
            if count >= CustomAlertRuleJSON.maxRead, place + 1 < documents.count {
                results.append(SigmaImportResult(warnings: [tr("the file has more than \(CustomAlertRuleJSON.maxRead) rules")]))
                break
            }
        }
        return results
    }

    private static func parseAll(_ text: String) throws -> [SigmaYAMLNode] {
        do {
            let documents = try ReferenceSigmaYAML.parseDocuments(try CustomRuleFile.text(Data(text.utf8), upTo: maxBytes))
            guard !documents.isEmpty else { throw SigmaImportError.notARule(tr("empty document")) }
            return documents
        } catch let error as CustomRuleProblem { throw SigmaImportError.unreadable(error.reason) }
        catch let error as SigmaYAMLError { throw SigmaImportError.malformed(line: error.line, reason: error.reason) }
    }

    static func convertDocument(_ doc: SigmaYAMLNode) -> SigmaImportResult {
        var result = SigmaImportResult()
        guard let detection = doc["detection"], detection.isMapping else {
            result.warnings.append(tr("no detection block: nothing to import"))
            return result
        }
        guard let condition = detection["condition"]?.scalarValue, !condition.isEmpty else {
            result.warnings.append(tr("no detection.condition: nothing to import"))
            return result
        }
        guard condition.utf8.count <= maxConditionLength else {
            result.warnings.append(tr("the condition is longer than \(maxConditionLength) characters, nothing was imported"))
            return result
        }
        let title = String((doc["title"]?.scalarValue ?? stored("Sigma rule")).prefix(CustomAlertRule.maxTitleLength))
        let sigmaID = doc["id"]?.scalarValue
        let severity = levelMap[(doc["level"]?.scalarValue ?? "").lowercased()] ?? .warning

        if detection["timeframe"] != nil { result.warnings.append(tr("timeframe is not evaluated, the rule matches flows, not a time window")) }
        let lowerCondition = condition.lowercased()
        if lowerCondition.hasPrefix("count") || lowerCondition.contains("count(") || lowerCondition.contains(" near ") {
            result.warnings.append(tr("condition “\(condition)”: aggregation (count/near) is not supported"))
            return result
        }
        let words = Set(identifiers(in: condition).map { $0.lowercased() })
        let hasAnd = words.contains("and"), hasOr = words.contains("or")
        if hasAnd && hasOr {
            result.warnings.append(tr("condition “\(condition)”: mixing “and” with “or” is not supported, nothing was imported"))
            return result
        }
        let combineAll = lowerCondition.hasPrefix("all of") || hasAnd

        let selectionKeys = detection.keys.filter { $0 != "condition" && $0 != "timeframe" }
        var names: [String] = [], known = Set<String>()
        var lacking: String?
        let terms = conditionTerms(in: condition)
        for term in terms {
            let matching: [String]
            if term.name.lowercased() == "them" {
                matching = selectionKeys
            } else if term.isPrefix {
                matching = selectionKeys.filter { $0.hasPrefix(term.name) }
            } else {
                matching = [term.name]
            }
            if term.negated {
                result.warnings.append(tr("condition “\(condition)”: negation is not applied, “\(term.name)” was left out, so the rule can match more than the original"))
                continue
            }
            if matching.isEmpty {
                lacking = lacking ?? term.name
                if term.isPrefix { result.warnings.append(tr("\(term.name + "*"): named by the condition but missing from detection")) }
            }
            for name in matching where known.insert(name).inserted { names.append(name) }
        }
        if names.isEmpty, terms.isEmpty, !words.contains("not") { names = selectionKeys }

        var merged: [CustomRuleClause] = []
        for name in names {
            guard let selection = detection[name] else {
                result.warnings.append(tr("\(name): named by the condition but missing from detection"))
                lacking = lacking ?? name
                continue
            }
            let selections = selection.sequenceValue ?? [selection]
            for (index, item) in selections.enumerated() {
                guard let pairs = item.mappingValue, !pairs.isEmpty else {
                    result.warnings.append(tr("\(name)[\(index)]: not a field→value map"))
                    lacking = lacking ?? name
                    continue
                }
                guard let clauses = clauses(for: pairs, name: "\(name)[\(index)]", warnings: &result.warnings) else {
                    lacking = lacking ?? name
                    continue
                }
                if combineAll { merged += clauses }
                else {
                    if result.rules.count >= maxRulesPerImport {
                        result.warnings.append(tr("\(name)[\(index)]: import limit of \(maxRulesPerImport) rules reached, the rest were skipped"))
                        continue
                    }
                    result.rules.append(makeRule(title: title, sigmaID: sigmaID, severity: severity, clauses: clauses))
                }
            }
        }
        if combineAll, let lacking {
            result.warnings.append(tr("condition “\(condition)”: “\(lacking)” cannot be used and the rule would match more without it, so it was not imported"))
        } else if combineAll, !merged.isEmpty {
            if merged.count > 16 {
                result.warnings.append(tr("“all of them” produced \(merged.count) conditions, over the limit of \(16), skipped"))
            } else {
                result.rules.insert(makeRule(title: title, sigmaID: sigmaID, severity: severity, clauses: merged), at: 0)
            }
        }
        if result.rules.isEmpty, result.warnings.isEmpty { result.warnings.append(tr("no selection matched the condition")) }
        return result
    }

    private static func makeRule(title: String, sigmaID: String?, severity: AlertSeverity, clauses: [CustomRuleClause]) -> CustomAlertRule {
        CustomAlertRule(title: title, notes: stored("Imported from Sigma"), severity: severity, matchMode: .all,
                        clauses: clauses, sigmaID: sigmaID)
    }

    static func clauses(for pairs: [SigmaYAMLTag], name: String, warnings: inout [String]) -> [CustomRuleClause]? {
        var clauses: [CustomRuleClause] = []
        for pair in pairs {
            let components = pair.key.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            let rawField = components.first ?? pair.key
            let modifiers = components.dropFirst().map { $0.lowercased() }
            guard let field = fieldMap[normalize(rawField)] else {
                warnings.append(tr("\(name): field “\(rawField)” has no eNGF flow equivalent"))
                return nil
            }
            let isAll = modifiers.contains("all")
            let others = modifiers.filter { $0 != "all" }
            if !others.allSatisfy({ modifierMap[$0] != nil }) {
                let bad = others.first { modifierMap[$0] == nil } ?? ""
                warnings.append(tr("\(name): modifier “|\(bad)” on “\(rawField)” is not supported (no regex engine in this subset)"))
                return nil
            }
            let op = others.isEmpty ? CustomRuleOperator.equals : (modifierMap[others[0]] ?? .equals)
            let values = pair.value.scalars
            if values.isEmpty {
                warnings.append(tr("\(name): “\(pair.key)” carries no value"))
                return nil
            }
            if isAll {
                for value in values { clauses.append(CustomRuleClause(field: field, op: op, values: [value])) }
            } else {
                clauses.append(CustomRuleClause(field: field, op: op, values: values))
            }
        }
        for clause in clauses {
            if let problem = clause.referenceProblem() {
                warnings.append("\(name): \(problem)")
                return nil
            }
        }
        return clauses.isEmpty ? nil : clauses
    }

    static func conditionTerms(in condition: String) -> [(name: String, isPrefix: Bool, negated: Bool)] {
        var terms: [(name: String, isPrefix: Bool, negated: Bool)] = []
        var pendingNot = false
        var current = ""
        func flush(prefix: Bool) {
            defer { current = "" }
            guard !current.isEmpty else { return }
            let lower = current.lowercased()
            if lower == "not" { pendingNot = true; return }
            if ["and", "or", "of", "all"].contains(lower) || current.first?.isNumber == true { return }
            terms.append((current, prefix, pendingNot))
            pendingNot = false
        }
        for ch in condition {
            if ch.isLetter || ch.isNumber || ch == "_" { current.append(ch) }
            else { flush(prefix: ch == "*") }
        }
        flush(prefix: false)
        return terms
    }

    static func identifiers(in condition: String) -> [String] {
        var out: [String] = [], current = ""
        for ch in condition {
            if ch.isLetter || ch.isNumber || ch == "_" { current.append(ch) }
            else { if !current.isEmpty { out.append(current) }; current = "" }
        }
        if !current.isEmpty { out.append(current) }
        return out.filter { $0.first.map { $0.isLetter || $0 == "_" } ?? false }
    }
}

extension CustomRuleOperator {
    static func referenceSupported(for field: CustomRuleField) -> [CustomRuleOperator] {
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

extension CustomRuleClause {
    func referenceProblem() -> String? {
        guard !values.isEmpty else { return tr("\(field.title): no value") }
        if !CustomRuleOperator.referenceSupported(for: field).contains(op) {
            return tr("\(field.title) cannot use “\(op.title)”")
        }
        for v in values where v.isEmpty { return tr("\(field.title): empty value") }
        for v in values where v.count > 200 { return tr("\(field.title): value longer than \(200) characters") }
        if op.takesUpperBound {
            guard upperValues.count == values.count else { return tr("\(field.title): “between” needs one upper bound per lower bound") }
            for v in upperValues where v.isEmpty { return tr("\(field.title): empty upper bound") }
        }
        for v in values + (op.takesUpperBound ? upperValues : []) {
            if [.remotePort, .sizeBytes].contains(field), Int64(v) == nil { return tr("\(field.title): “\(v)” is not a number") }
            if op == .cidr, CIDR(v) == nil { return tr("\(field.title): “\(v)” is not a valid CIDR") }
        }
        return nil
    }
}

extension CustomAlertRule {
    func referenceProblem() -> String? {
        let trimmed = title.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return tr("Rule needs a title") }
        if clauses.isEmpty { return tr("Rule needs at least one condition") }
        if clauses.count > 16 { return tr("More than \(16) conditions") }
        for clause in clauses { if let problem = clause.referenceProblem() { return problem } }
        return nil
    }
}
