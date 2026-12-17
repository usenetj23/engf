import Foundation

@testable import ENGFCore


public struct ReferenceConnectionQuery: Sendable, Equatable {
    public enum Field: String, Sendable, CaseIterable {
        case app, host, ip, port, proto, country, city, verdict, rule, list, dir
    }

    public struct Term: Sendable, Hashable {
        public var field: Field?
        public var value: String
        public var isNegated: Bool
        let isQuoted: Bool
        let foldedValue: String
        let cidr: CIDR?

        public init(field: Field?, value: String, isNegated: Bool = false) {
            self.init(field: field, value: value, isNegated: isNegated, isQuoted: false)
        }

        init(field: Field?, value: String, isNegated: Bool, isQuoted: Bool) {
            self.field = field
            self.value = value
            self.isNegated = isNegated
            self.isQuoted = isQuoted
            self.foldedValue = value.lowercased()
            self.cidr = field == .ip ? CIDR(value) : nil
        }

        public static func == (a: Term, b: Term) -> Bool {
            a.field == b.field && a.value == b.value && a.isNegated == b.isNegated
        }

        public func hash(into hasher: inout Hasher) {
            hasher.combine(field); hasher.combine(value); hasher.combine(isNegated)
        }

        public var text: String {
            let quoted = field == nil ? Self.quotedWord(value, isNegated: isNegated) : Self.quoted(value)
            let body = field.map { "\($0.rawValue):\(quoted)" } ?? quoted
            return isNegated ? "-" + body : body
        }

        static func quotedWord(_ value: String, isNegated: Bool) -> String {
            let reads = value.contains(":") || value.hasPrefix("-") || !isNegated && ReferenceConnectionQuery.operators.contains(value)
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
    public var terms: [Term] { alternatives.flatMap { $0 } }

    public var isEmpty: Bool { alternatives.isEmpty }

    public var key: String { alternatives.map { $0.map(\.text).joined(separator: " ") }.joined(separator: " OR ") }

    public var needsNames: Bool { terms.contains { $0.field == .rule || $0.field == .list } }

    public static func parse(_ text: String) -> ReferenceConnectionQuery {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let terms = parsed(scan(trimmed)).compactMap(\.term).filter { $0.field != nil || $0.value != "-" }
        return ReferenceConnectionQuery(text: trimmed, alternatives: alternatives(of: terms))
    }

    static let operators: Set<String> = ["OR", "AND", "NOT"]

    private static func alternatives(of terms: [Term]) -> [[Term]] {
        var result: [[Term]] = []
        var current: [Term] = []
        var negateNext = false
        for term in terms {
            let isOperator = term.field == nil && !term.isNegated && !term.isQuoted
            if isOperator && term.value == "OR" {
                if !current.isEmpty { result.append(current) }
                current = []; negateNext = false
            } else if isOperator && term.value == "AND" {
                continue
            } else if isOperator && term.value == "NOT" {
                negateNext.toggle()
            } else {
                current.append(negateNext ? Term(field: term.field, value: term.value, isNegated: !term.isNegated, isQuoted: term.isQuoted) : term)
                negateNext = false
            }
        }
        if !current.isEmpty { result.append(current) }
        return result
    }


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
        guard let last = scan(text).last, !(text.last?.isWhitespace ?? true) || last.isOpen else { return [] }
        let head = String(Array(text)[..<last.start])
        var word = last.raw
        var sign = ""
        if word.hasPrefix("-") { word.removeFirst(); sign = "-" }
        guard !word.isEmpty else { return [] }

        guard let colon = word.firstIndex(of: ":") else {
            let prefix = word.lowercased()
            return Field.allCases.filter { $0.rawValue.hasPrefix(prefix) }
                .prefix(limit)
                .map { Completion(label: "\(sign)\($0.rawValue):", text: "\(head)\(sign)\($0.rawValue):") }
        }
        guard let field = Field(rawValue: word[..<colon].lowercased()) else { return [] }
        var typed = String(word[word.index(after: colon)...])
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
            let term = Term(field: field, value: value, isNegated: !sign.isEmpty)
            return Completion(label: term.text, text: head + term.text + " ")
        }
    }


    public func matches(_ connection: Connection, in context: Context = Context()) -> Bool {
        let hasTextTerms = terms.contains { $0.field == nil }
        let genericFields = hasTextTerms ? Self.genericFields(connection, context: context) : []
        return isEmpty || alternatives.contains { terms in
            Self.matchesAll(terms, connection: connection, context: context, genericFields: genericFields)
        }
    }

    private static func matchesAll(_ terms: [Term], connection: Connection, context: Context, genericFields: [String]) -> Bool {
        terms.allSatisfy { term in
            let matched: Bool
            if let field = term.field {
                matched = Self.matches(field, term: term, connection: connection, context: context)
            } else {
                matched = genericFields.contains { $0.contains(term.foldedValue) }
            }
            return term.isNegated ? !matched : matched
        }
    }

    private static func matches(_ field: Field, term: Term, connection: Connection, context: Context) -> Bool {
        let endpoint = connection.endpoint
        let geo = endpoint.geo
        let value = term.value, folded = term.foldedValue

        switch field {
        case .app:
            return [connection.app.name, connection.app.bundleID ?? "", connection.app.path]
                .contains { $0.lowercased().contains(folded) }
        case .host:
            guard let host = endpoint.host ?? context.resolvedHosts[endpoint.ip] else { return false }
            return Self.host(DomainName.normalize(host), matches: DomainName.normalize(value))
        case .ip:
            if let cidr = term.cidr {
                guard let address = IPAddress(endpoint.ip) else { return false }
                return cidr.contains(address)
            }
            return endpoint.ip.lowercased().contains(folded)
        case .port:
            return String(connection.servicePort) == value
                || PortServices.name(for: connection.servicePort)?.lowercased() == folded
        case .proto:
            return endpoint.transport.rawValue == folded || endpoint.transport.title.lowercased() == folded
        case .country:
            guard context.showLocations, let geo else { return false }
            if folded.count == 2 { return geo.countryCode.lowercased() == folded }
            let name = geo.country.lowercased()
            return name.indices.contains { i in
                (i == name.startIndex || !name[name.index(before: i)].isLetter) && name[i...].hasPrefix(folded)
            }
        case .city:
            guard context.showLocations, let geo else { return false }
            return geo.city.lowercased().contains(folded)
        case .verdict:
            return connection.verdict.action.rawValue == folded
        case .rule:
            guard let id = connection.verdict.matchedRuleID, let name = context.ruleNames[id] else { return false }
            return name.lowercased().contains(folded)
        case .list:
            guard let id = connection.verdict.matchedBlocklistID, let name = context.listNames[id] else { return false }
            return name.lowercased().contains(folded)
        case .dir:
            switch folded {
            case "in", "incoming": return connection.direction == .incoming
            case "out", "outgoing": return connection.direction == .outgoing
            default: return false
            }
        }
    }

    private static func host(_ host: String, matches needle: String) -> Bool {
        guard !needle.isEmpty else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        for index in labels.indices {
            let suffix = labels[index...].joined(separator: ".")
            if suffix.hasPrefix(needle), !suffix.dropFirst(needle.count).contains(".") { return true }
        }
        return false
    }

    private static func genericFields(_ connection: Connection, context: Context) -> [String] {
        let endpoint = connection.endpoint
        var values = [
            connection.app.name,
            endpoint.host ?? "",
            context.resolvedHosts[endpoint.ip] ?? "",
            endpoint.ip,
            String(connection.servicePort),
            endpoint.transport.title,
            PortServices.name(for: connection.servicePort) ?? "",
        ]
        if context.showLocations {
            values += [endpoint.geo?.city ?? "", endpoint.geo?.country ?? "", endpoint.geo?.countryCode ?? ""]
        }
        if context.searchesInterface { values += [connection.interface.name, connection.interface.displayName] }
        return values.map { $0.lowercased() }
    }


    private struct Piece {
        let term: Term?
        let tokens: Range<Int>
    }

    private static func parsed(_ scanned: [ScannedToken]) -> [Piece] {
        var pieces: [Piece] = []
        var index = 0

        while index < scanned.count {
            let start = index
            let token = scanned[index]
            var rawBody = token.raw
            var valueBody = token.value
            var negated = false

            if rawBody.hasPrefix("-"), valueBody.hasPrefix("-"), valueBody.count > 1 {
                negated = true
                valueBody.removeFirst()
                if rawBody.hasPrefix("-") { rawBody.removeFirst() }
            }

            guard !valueBody.isEmpty else {
                let term = token.raw.isEmpty ? nil : Term(field: nil, value: token.value)
                index += 1
                pieces.append(Piece(term: term, tokens: start..<index))
                continue
            }

            if let rawColon = rawBody.firstIndex(of: ":"),
               !rawBody[..<rawColon].contains(where: { $0 == "\"" || $0 == "'" }),
               let field = Field(rawValue: rawBody[..<rawColon].lowercased()) {
                let valueColon = valueBody.firstIndex(of: ":") ?? valueBody.startIndex
                var value = String(valueBody[valueBody.index(after: valueColon)...])

                if value.isEmpty, index + 1 < scanned.count, !scanned[index + 1].raw.hasPrefix("-") {
                    index += 1
                    value = scanned[index].value
                }
                index += 1
                pieces.append(Piece(term: value.isEmpty ? nil : Term(field: field, value: value, isNegated: negated),
                                    tokens: start..<index))
                continue
            }

            index += 1
            let quoted = rawBody.first == "\"" || rawBody.first == "'"
            pieces.append(Piece(term: Term(field: nil, value: valueBody, isNegated: negated, isQuoted: quoted), tokens: start..<index))
        }
        return pieces
    }

    private struct ScannedToken {
        let raw: String
        let value: String
        let start: Int
        let isOpen: Bool
    }

    private static func canOpenQuote(in raw: String) -> Bool {
        raw.isEmpty || raw == "-" || raw.last == ":"
    }

    private static func scan(_ input: String) -> [ScannedToken] {
        let characters = Array(input)
        var tokens: [ScannedToken] = []
        var index = 0

        while index < characters.count {
            while index < characters.count, characters[index].isWhitespace { index += 1 }
            guard index < characters.count else { break }

            let start = index
            var raw = ""
            var value = ""
            var quote: Character?

            while index < characters.count {
                let character = characters[index]
                if let activeQuote = quote {
                    if character == activeQuote {
                        quote = nil
                        raw.append(character)
                        index += 1
                    } else if character == "\\" && index + 1 < characters.count,
                              characters[index + 1] == activeQuote || characters[index + 1] == "\\" {
                        let escaped = characters[index + 1]
                        raw.append(character)
                        raw.append(escaped)
                        value.append(escaped)
                        index += 2
                    } else {
                        raw.append(character)
                        value.append(character)
                        index += 1
                    }
                } else if character.isWhitespace {
                    break
                } else if (character == "\"" || character == "'") && canOpenQuote(in: raw) {
                    quote = character
                    raw.append(character)
                    index += 1
                } else {
                    raw.append(character)
                    value.append(character)
                    index += 1
                }
            }

            tokens.append(ScannedToken(raw: raw, value: value, start: start, isOpen: quote != nil))
        }

        return tokens
    }
}
