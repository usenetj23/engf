import ENGFRust
import Foundation

final class SearchCore: @unchecked Sendable {
    private static let word = UInt8(ConnectionQuery.Field.allCases.count)

    let search: OpaquePointer?
    private let fields: Set<UInt8>

    init(_ alternatives: [[ConnectionQuery.Term]]) {
        fields = Set(alternatives.joined().map { Self.number($0.field) })
        var w = RuleWire(reserving: 128)
        w.list(alternatives) { w, terms in
            w.list(terms) { w, term in
                w.byte(Self.number(term.field)); w.flag(term.isNegated)
                w.characters(term.field == .host ? DomainName.normalize(term.value) : term.value.lowercased())
                w.optional(term.field == .ip ? CIDR(term.value) : nil) { $0.range($1) }
            }
        }
        search = w.bytes.withUnsafeBufferPointer { engf_search_new($0.baseAddress, $0.count) }
    }

    deinit { engf_search_free(search) }

    private static func number(_ field: ConnectionQuery.Field?) -> UInt8 {
        field.flatMap(ConnectionQuery.Field.allCases.firstIndex(of:)).map(UInt8.init) ?? word
    }


    static func parse(_ text: String) -> [[ConnectionQuery.Term]] {
        let bytes = RuleWire.characters(text, composed: false)
        let room = text.utf8.count, capacity = (room + 1) / 2
        guard room > 0 else { return [] }
        return withUnsafeTemporaryAllocation(of: EngfSearchTerm.self, capacity: capacity) { terms in
            var count = 0
            let values = [UInt8](unsafeUninitializedCapacity: room) { values, filled in
                count = engf_search_parse(bytes, bytes.count, terms.baseAddress, capacity, values.baseAddress, room)
                filled = count <= capacity ? terms[..<count].reduce(0) { $0 + Int($1.length) } : 0
            }
            guard count <= capacity else { return [] }
            var alternatives: [[ConnectionQuery.Term]] = [], start = 0
            for term in terms[..<count] {
                let end = start + Int(term.length)
                if term.opens { alternatives.append([]) }
                alternatives[alternatives.count - 1].append(.init(field: term.field < word ? ConnectionQuery.Field.allCases[Int(term.field)] : nil,
                                                                  value: String(decoding: values[start..<end], as: UTF8.self), isNegated: term.is_negated))
                start = end
            }
            return alternatives
        }
    }

    static func logBytes(_ alternatives: [[ConnectionQuery.Term]]) -> [UInt8] {
        guard !alternatives.isEmpty else { return [] }
        var w = RuleWire(reserving: 128)
        w.number(Int64(getuid()))
        w.list(alternatives) { w, terms in
            w.list(terms) { w, term in
                w.byte(number(term.field)); w.flag(term.isNegated)
                w.list(logValues(term)) { $0.text($1) }
                w.list(term.field == nil || term.field == .service ? ServiceNames.domains(named: term.value) : []) { $0.text($1) }
                w.optional(term.field == .ip ? CIDR(term.value) : nil) { $0.range($1) }
            }
        }
        return w.bytes
    }

    private static func logValues(_ term: ConnectionQuery.Term) -> [String] {
        let value = term.value.lowercased()
        switch term.field {
        case .host: return [DomainName.normalize(term.value)]
        case .port: return UInt16(value) == nil ? PortServices.ports(named: value).map(String.init) : [value]
        case .country:
            guard value.count != 2 else { return [value] }
            let locales = [Locale(identifier: "en_US")] + (Localization.language == "en" ? [] : [Localization.locale])
            return Locale.Region.isoRegions.map(\.identifier).filter { code in
                guard code.count == 2 else { return false }
                return locales.compactMap { $0.localizedString(forRegionCode: code)?.lowercased() }.contains { name in
                    name.hasPrefix(value) || name.split { !$0.isLetter }.contains { $0.hasPrefix(value) }
                }
            }.map { $0.lowercased() }
        default: return [value]
        }
    }

    static func lastWord(of text: String) -> (start: String.Index, isOpen: Bool)? {
        let bytes = RuleWire.characters(text, composed: false)
        var isOpen = false
        let start = engf_search_last(bytes, bytes.count, &isOpen)
        return start < 0 ? nil : (text.utf8.index(text.startIndex, offsetBy: start), isOpen)
    }


    func matches(_ connection: Connection, in context: ConnectionQuery.Context) -> Bool {
        var w = RuleWire(reserving: 192)
        w.raw(fields.contains(Self.number(.ip)) ? IPAddress(connection.endpoint.ip)?.bytes ?? [] : [])
        for field in ConnectionQuery.Field.allCases where fields.contains(Self.number(field)) {
            w.list(Self.texts(of: connection, for: field, in: context)) { $0.characters($1) }
        }
        if fields.contains(Self.word) { w.list(Self.words(of: connection, in: context)) { $0.characters($1.lowercased()) } }
        return w.bytes.withUnsafeBufferPointer { engf_search_matches(search, $0.baseAddress, $0.count) }
    }

    static func facts(of connection: Connection) -> [UInt8] {
        let neutral = ConnectionQuery.Context(showLocations: true)
        let endpoint = connection.endpoint
        var w = RuleWire(reserving: 384)
        w.raw(IPAddress(endpoint.ip)?.bytes ?? [])
        for field in ConnectionQuery.Field.allCases {
            let texts: [String] = switch field {
            case .rule: connection.verdict.matchedRuleID.map { [$0.uuidString] } ?? []
            case .list: connection.verdict.matchedBlocklistID.map { [$0.uuidString] } ?? []
            default: texts(of: connection, for: field, in: neutral)
            }
            w.list(texts) { $0.characters($1) }
        }
        let words = [connection.app.name, endpoint.host ?? "", String(connection.servicePort), endpoint.transport.title,
                     PortServices.name(for: connection.servicePort) ?? "", ServiceNames.name(of: endpoint.host) ?? ""]
        let place = endpoint.geo.map { [$0.city, $0.countryCode] + countries($0) } ?? []
        for list in [words, place, [connection.interface.name, connection.interface.displayName]] {
            w.list(list) { $0.characters($1.lowercased()) }
        }
        return w.bytes
    }

    private static func texts(of connection: Connection, for field: ConnectionQuery.Field, in context: ConnectionQuery.Context) -> [String] {
        let endpoint = connection.endpoint, geo = context.showLocations ? endpoint.geo : nil
        switch field {
        case .app: return [connection.app.name, connection.app.bundleID ?? "", connection.app.path].map { $0.lowercased() }
        case .host: return (endpoint.host ?? context.resolvedHosts[endpoint.ip]).map { [DomainName.normalize($0)] } ?? []
        case .ip: return [endpoint.ip.lowercased()]
        case .port: return [String(connection.servicePort)] + (PortServices.name(for: connection.servicePort).map { [$0.lowercased()] } ?? [])
        case .proto: return [endpoint.transport.rawValue, endpoint.transport.title.lowercased()]
        case .country: return geo.map { [$0.countryCode.lowercased()] + countries($0).map { $0.lowercased() } } ?? []
        case .city: return geo.map { [$0.city.lowercased()] } ?? []
        case .verdict: return [connection.verdict.action.rawValue]
        case .rule: return connection.verdict.matchedRuleID.flatMap { context.ruleNames[$0] }.map { [$0.lowercased()] } ?? []
        case .list: return connection.verdict.matchedBlocklistID.flatMap { context.listNames[$0] }.map { [$0.lowercased()] } ?? []
        case .dir: return connection.direction == .incoming ? ["in", "incoming"] : ["out", "outgoing"]
        case .network:
            guard connection.endpoint.isOnLocalNetwork else { return ["internet", "wan"] }
            return ListeningSocket.isLoopback(endpoint.ip) ? ["lan", "local", "loopback"] : ["lan", "local"]
        case .interface: return [connection.interface.name, connection.interface.displayName].map { $0.lowercased() }
        case .state: return [connection.state.rawValue] + (connection.isLive ? ["live"] : [])
        case .user: return connection.app.userID.map { id in
            (id == getuid() ? ["me"] : []) + (ProcessOwner.system.matches(id) ? ["system"] : id == getuid() ? [] : ["other"])
        } ?? []
        case .service: return ServiceNames.name(of: endpoint.host).map { [$0.lowercased()] } ?? []
        }
    }

    private static func countries(_ geo: GeoLocation) -> [String] {
        let title = geo.countryTitle
        return title == geo.country ? [title] : [geo.country, title]
    }

    private static func words(of connection: Connection, in context: ConnectionQuery.Context) -> [String] {
        let endpoint = connection.endpoint
        var values = [
            connection.app.name,
            endpoint.host ?? "",
            context.resolvedHosts[endpoint.ip] ?? "",
            endpoint.ip,
            String(connection.servicePort),
            endpoint.transport.title,
            PortServices.name(for: connection.servicePort) ?? "",
            ServiceNames.name(of: endpoint.host) ?? "",
        ]
        if context.showLocations, let geo = endpoint.geo { values += [geo.city, geo.countryCode] + countries(geo) }
        if context.searchesInterface { values += [connection.interface.name, connection.interface.displayName] }
        return values
    }
}

extension RuleWire {
    mutating func characters(_ text: String) { raw(Self.characters(text, composed: true)) }

    static func characters(_ text: String, composed: Bool) -> [UInt8] {
        if text.utf8.allSatisfy({ $0 < 0x80 && $0 != 0x0d }) { return Array(text.utf8) }
        var bytes: [UInt8] = []
        for character in text {
            let character = composed ? String(character).precomposedStringWithCanonicalMapping : String(character)
            if character.unicodeScalars.count == 1 {
                bytes.append(contentsOf: character.utf8)
            } else {
                bytes.append(0xc0)
                for byte in character.utf8 { bytes += [byte >> 6, byte >> 3 & 7, byte & 7].map { 0xf8 | $0 } }
                bytes.append(0xc1)
            }
        }
        return bytes
    }
}
