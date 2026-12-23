import Foundation


public struct ConnectionQuery: Sendable, Equatable {
    public enum Field: String, Sendable, CaseIterable {
        case app, host, ip, port, proto, country, city, verdict, rule, list, dir, network, interface, state, user, service

        public var fixedValues: [String]? {
            switch self {
            case .verdict: ["allow", "deny"]
            case .dir: ["in", "out"]
            case .proto: TransportProtocol.allCases.map(\.rawValue)
            case .network: ["lan", "internet", "loopback"]
            case .state: ["live", "established", "datagram", "closed", "blocked"]
            case .user: ["me", "system", "other"]
            default: nil
            }
        }
    }

    public struct Term: Sendable, Hashable {
        public var field: Field?
        public var value: String
        public var isNegated: Bool

        public init(field: Field?, value: String, isNegated: Bool = false) {
            self.field = field; self.value = value; self.isNegated = isNegated
        }

        public var text: String {
            let quoted = field == nil ? Self.quotedWord(value, isNegated: isNegated) : Self.quoted(value, force: value.hasPrefix("!"))
            let body = field.map { "\($0.rawValue):\(quoted)" } ?? quoted
            return isNegated ? "-" + body : body
        }

        static func quotedWord(_ value: String, isNegated: Bool) -> String {
            let reads = value.contains(":") || value.hasPrefix("-") || value.hasPrefix("!") || ["lan", "wan"].contains(value.lowercased()) || !isNegated && ConnectionQuery.operators.contains(value)
            return reads ? quoted(value, force: true) : quoted(value)
        }

        static func quoted(_ value: String, force: Bool = false) -> String {
            guard force || value.isEmpty || value.contains(where: { $0.isWhitespace || $0 == "\"" || $0 == "'" }) else { return value }
            let escaped = value.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
            return "\"\(escaped)\""
        }
    }

    public struct Context: Sendable {
        public var showLocations: Bool
        public var searchesInterface: Bool
        public var ruleNames: [UUID: String]
        public var listNames: [UUID: String]
        public var resolvedHosts: [String: String]

        public init(showLocations: Bool = true, searchesInterface: Bool = false,
                    ruleNames: [UUID: String] = [:], listNames: [UUID: String] = [:], resolvedHosts: [String: String] = [:]) {
            self.showLocations = showLocations
            self.searchesInterface = searchesInterface
            self.ruleNames = ruleNames
            self.listNames = listNames
            self.resolvedHosts = resolvedHosts
        }
    }

    public let text: String
    public let alternatives: [[Term]]
    let core: SearchCore?

    public static func == (a: ConnectionQuery, b: ConnectionQuery) -> Bool { a.text == b.text && a.alternatives == b.alternatives }

    public var terms: [Term] { alternatives.flatMap { $0 } }

    public var isEmpty: Bool { alternatives.isEmpty }

    public var key: String { alternatives.map { $0.map(\.text).joined(separator: " ") }.joined(separator: " OR ") }

    public var needsNames: Bool { terms.contains { $0.field == .rule || $0.field == .list } }

    public static func parse(_ text: String) -> ConnectionQuery {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let alternatives = SearchCore.parse(trimmed)
        return ConnectionQuery(text: trimmed, alternatives: alternatives, core: alternatives.isEmpty ? nil : SearchCore(alternatives))
    }

    static let operators: Set<String> = ["OR", "AND", "NOT"]


    public struct Completion: Sendable, Hashable, Identifiable {
        public var label: String
        public var text: String
        public var id: String { text }
    }

    public struct Candidate: Sendable, Equatable {
        public let value: String
        let folded: String
    }

    public static func candidates(_ values: some Sequence<String>) -> [Candidate] {
        var seen = Set<String>()
        var result: [Candidate] = []
        for value in values where !value.isEmpty {
            let folded = value.lowercased()
            if seen.insert(folded).inserted { result.append(Candidate(value: value, folded: folded)) }
        }
        return result
    }

    public static func completions(for text: String, limit: Int = 8, values: (Field) -> [String]) -> [Completion] {
        completions(for: text, limit: limit, candidates: { candidates(values($0)) })
    }

    public static func completions(for text: String, limit: Int = 8, candidates: (Field) -> [Candidate]) -> [Completion] {
        guard let last = SearchCore.lastWord(of: text), !(text.last?.isWhitespace ?? true) || last.isOpen else { return [] }
        let head = String(text[..<last.start])
        var word = String(text[last.start...])
        var sign = ""
        if let first = word.first, first == "-" || first == "!" { word.removeFirst(); sign = String(first) }
        guard !word.isEmpty else { return [] }

        guard let colon = word.firstIndex(of: ":") else {
            let prefix = word.lowercased()
            return Field.allCases.filter { $0.rawValue.hasPrefix(prefix) }
                .prefix(limit)
                .map { Completion(label: "\(sign)\($0.rawValue):", text: "\(head)\(sign)\($0.rawValue):") }
        }
        guard let field = Field(rawValue: word[..<colon].lowercased()) else { return [] }
        var typed = String(word[word.index(after: colon)...])
        var isNegated = !sign.isEmpty
        if typed.hasPrefix("!") { typed.removeFirst(); isNegated.toggle() }
        if let quote = typed.first, quote == "\"" || quote == "'" { typed.removeFirst() }
        if let quote = typed.last, quote == "\"" || quote == "'" { typed.removeLast() }
        let folded = typed.lowercased()

        var starts: [String] = [], contains: [String] = []
        for candidate in candidates(field) {
            if folded.isEmpty || candidate.folded.hasPrefix(folded) {
                starts.append(candidate.value)
                if starts.count == limit { break }
            } else if contains.count < limit, candidate.folded.contains(folded) {
                contains.append(candidate.value)
            }
        }
        return (starts + contains).prefix(limit).map { value in
            let term = Term(field: field, value: value, isNegated: isNegated)
            return Completion(label: term.text, text: head + term.text + " ")
        }
    }

    public static func completions(for text: String, across fields: [Field], limit: Int = 12, candidates: (Field) -> [Candidate]) -> [Completion] {
        let found = completions(for: text, limit: limit, candidates: candidates).filter { completion in
            Field.allCases.filter { !fields.contains($0) }.allSatisfy { !completion.label.hasSuffix("\($0.rawValue):") }
        }
        guard let last = SearchCore.lastWord(of: text), !(text.last?.isWhitespace ?? true) else { return found }
        var word = String(text[last.start...]), sign = ""
        if let first = word.first, first == "-" || first == "!" { word.removeFirst(); sign = String(first) }
        guard word.count >= 2, !word.contains(where: { ":\"'".contains($0) }) else { return found }
        let values = fields.flatMap { completions(for: "\(text[..<last.start])\(sign)\($0.rawValue):\(word)", limit: 3, candidates: candidates) }
        return Array((found + values).prefix(limit))
    }


    func logBytes() -> [UInt8] { SearchCore.logBytes(alternatives) }

    public func matches(_ connection: Connection, in context: Context = Context()) -> Bool {
        core?.matches(connection, in: context) ?? true
    }
}
