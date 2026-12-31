import ENGFRust
import Foundation

public struct CountryWatch: Sendable, Codable, Equatable {
    struct Country: Sendable, Codable, Equatable {
        var code: String
        var first: Date
        var isNew: Bool
    }

    struct Program: Sendable, Codable, Equatable {
        var id: String
        var since: Date
        var day: Date
        var days: UInt32
        var countries: [Country]
    }

    private(set) var programs: [Program] = []

    public init() {}

    public var isEmpty: Bool { programs.isEmpty }

    private struct Key: Hashable { let program: String, code: String }
    private struct Visit: Hashable { let key: Key, day: Int }

    public mutating func observe(_ connections: [Connection], now: Date) -> Bool {
        let known = Set(programs.flatMap { program in program.countries.map { Key(program: program.id, code: $0.code) } })
        var contacts: [Visit: (first: Date, last: Date)] = [:]
        for c in connections {
            guard let key = Self.key(c), Self.isWatched(c, isKnown: known.contains(key)) else { continue }
            let visit = Visit(key: key, day: Int((c.firstSeen.timeIntervalSinceReferenceDate / 86_400).rounded(.down)))
            let seen = contacts[visit]
            contacts[visit] = (min(seen?.first ?? c.firstSeen, c.firstSeen), max(seen?.last ?? c.lastSeen, c.lastSeen))
        }
        var w = RuleWire(reserving: 1_024 + programs.count * 120 + contacts.count * 80)
        w.time(now)
        w.list(programs) { w, program in
            w.raw(Array(program.id.utf8)); w.time(program.since); w.time(program.day); w.number(program.days)
            w.list(program.countries) { $0.raw(Array($1.code.utf8)); $0.time($1.first); $0.flag($1.isNew) }
        }
        w.list(contacts) { $0.raw(Array($1.key.key.program.utf8)); $0.raw(Array($1.key.key.code.utf8)); $0.time($1.value.first); $0.time($1.value.last) }
        guard let answer = engf_detect_countries(w.bytes, w.bytes.count) else { return false }
        var block = PcapBlock(answer)
        let updated = block.list { block in
            Program(id: block.text(), since: block.time(), day: block.time(), days: block.number(),
                    countries: block.list { Country(code: $0.text(), first: $0.time(), isNew: $0.flag()) })
        }
        defer { programs = updated }
        return updated != programs
    }

    public func findings(connections: [Connection], now: Date) -> [SecurityAlert] {
        let start = now.addingTimeInterval(-86_400)
        let fresh = programs.compactMap { program -> (id: String, countries: [Country])? in
            let new = program.countries.filter { $0.isNew && $0.first >= start && $0.first <= now }
            return new.isEmpty ? nil : (program.id, new)
        }
        guard !fresh.isEmpty else { return [] }
        let wanted = Set(fresh.flatMap { program in program.countries.map { Key(program: program.id, code: $0.code) } })
        var reached: [Key: Connection] = [:]
        for c in connections {
            guard let key = Self.key(c), wanted.contains(key), Self.isWatched(c, isKnown: false) else { continue }
            if reached[key].map({ c.firstSeen < $0.firstSeen }) ?? true { reached[key] = c }
        }
        return fresh.compactMap { program in
            let places = program.countries.compactMap { country in reached[Key(program: program.id, code: country.code)].map { (country, $0) } }
            guard let name = places.first?.1.app.name, let latest = places.map(\.0.first).max() else { return nil }
            let words = places.map { "\(CountryCatalog.storedName(of: $0.0.code)) (\($0.1.endpoint.displayHost))" }
            let isWatchlisted = places.contains { SecurityAlertEngine.watchlistCountries.contains($0.0.code) }
            return SecurityAlert(kind: .newCountry, severity: isWatchlisted ? .warning : .info,
                                 message: stored("\(name) connected for the first time to \(words.joined(separator: ", "))"),
                                 entity: "app:\(name)", appNames: [name], occurredAt: latest)
        }
    }

    private static func key(_ c: Connection) -> Key? {
        guard let code = c.endpoint.geo?.countryCode, code.utf8.count == 2 else { return nil }
        return Key(program: c.app.id, code: code)
    }

    private static func isWatched(_ c: Connection, isKnown: Bool) -> Bool {
        guard c.direction == .outgoing, !c.isDenied, c.attemptsLetThrough > 0, c.endpoint.onLocalSubnet != true, c.app.id != AppIdentity.kernel.id,
              !KnownBrowsers.isBrowser(c.app), !AlertCalibration.isOwnTraffic(c) else { return false }
        return isKnown || !SharedInfrastructure.isSharedAddress(c.endpoint.ip) && !SharedInfrastructure.isCloudEdgeHost(c.endpoint.host)
    }
}
