import Foundation
import Testing
@testable import ENGFCore

@Suite("Rust search") struct SearchCoreTests {
    private typealias Seeded = RuleIndexFixture.Seeded
    private static let ruleID = UUID(), listID = UUID()
    private static let newFields = ["network", "interface", "state", "user"]

    private static let pieces = [
        "app:", "HOST:", "host:", "ip:", "port:", "proto:", "country:", "city:", "verdict:", "rule:", "list:", "dir:", "unknown:", ":", "-", "-", "\"", "\"", "'", "\\", "\\\"",
        " ", " ", " ", " OR ", " AND ", " NOT ", "or", "OR", "\t", "\u{a0}", "\r\n", "\n", "\u{301}", "\u{200d}", "\u{20dd}", "\u{fe0f}",
        "slack", "Safari", "com.", "example", ".", "example.com", "Example.COM.", "443", "https", "53", "dns", "tcp", "UDP", "quic", "10.0.0.0/8", "10.1.2.3", "2001:db8::/32", "/24",
        "de", "DE", "den", "states", "Swe", "Kraków", "krako\u{301}w", "k", "K", "É", "e", "e\u{30a}", "👨‍👩‍👧", "👨", "🇵🇱", "🇵", "İ", "ß", "ſ", "σ", "ς", "한", "\u{1112}\u{1161}\u{11ab}", "\u{1112}",
        "allow", "deny", "ask", "in", "incoming", "out", "Trackers", "block", "en0", "wi-fi", "a\"b", "x'y",
    ]
    private static let names = ["Slack", "Safari", "Kraków", "Krako\u{301}w", "👨‍👩‍👧 Family", "e\u{30a}x", "İstanbul", "K", "a\"b x'y", "한글", "a\r\nb", "ΣΑΣ", "x\u{20dd}y", "-", "", "🇵🇱🇩🇪", "app:x"]
    private static let hosts = [nil, nil, "wss.chat.example.com", "Example.COM.", "notexample.com", "example.com.evil.net", "", ".", "a..example", "kraków.example", "krako\u{301}w.example", "e\u{30a}.com"]
    private static let addresses = ["10.1.2.3", "203.0.113.24", "2001:db8::1", "::ffff:10.1.2.3", "nonsense", ""]
    private static let countries = [("Sweden", "SE"), ("Germany", "DE"), ("United States", "US"), ("Côte d’Ivoire", "CI"), ("Cote\u{301} Île-de-X", "DE"), ("", "??"), ("de\u{301}n de", "XX")]

    private static func text(_ r: inout Seeded) -> String {
        if r.pick(2) == 0 {
            return (r.pick(4) == 0 ? "-" : "") + ["", "app:", "host:", "ip:", "port:", "proto:", "country:", "city:", "verdict:", "rule:", "list:", "dir:"][r.pick(12)] + pieces[19 + r.pick(pieces.count - 19)]
        }
        return (0..<(1 + r.pick(8))).map { _ in pieces[r.pick(pieces.count)] }.joined()
    }

    private static func connection(_ r: inout Seeded) -> Connection {
        let app = AppIdentity(name: names[r.pick(names.count)], bundleID: r.pick(2) == 0 ? nil : "com.example.\(names[r.pick(3)])", path: "/Applications/\(names[r.pick(names.count)]).app/x", signing: .adHoc)
        let country = countries[r.pick(countries.count)]
        let geo = r.pick(4) == 0 ? nil : GeoLocation(city: names[r.pick(names.count)], country: country.0, countryCode: country.1, latitude: 50, longitude: 8)
        let endpoint = Endpoint(host: hosts[r.pick(hosts.count)], ip: addresses[r.pick(addresses.count)], port: [443, 53, 80, 4_430][r.pick(4)],
                                transport: TransportProtocol.allCases[r.pick(TransportProtocol.allCases.count)], geo: geo)
        let source: [Verdict.Source] = [.oneTimeDecision, .rule(ruleID), .blocklist(id: listID, entry: "x"), .rule(UUID())]
        var connection = Connection(app: app, endpoint: endpoint, direction: r.pick(3) == 0 ? .incoming : .outgoing,
                                    verdict: Verdict(action: RuleAction.allCases[r.pick(4)], source: source[r.pick(4)], reason: "test"))
        connection.interface = NetworkInterface(name: "en0", kind: .wifi)
        return connection
    }

    private func same(_ a: [ConnectionQuery.Term], _ b: [ReferenceConnectionQuery.Term]) -> Bool {
        a.elementsEqual(b) { $0.field?.rawValue == $1.field?.rawValue && $0.isNegated == $1.isNegated && Array($0.value.unicodeScalars) == Array($1.value.unicodeScalars) }
    }

    @Test func readsAndMatchesAsSwiftDid() {
        var r = Seeded(state: 41), hits = [String: Int](), misses = [String: Int]()
        let values: (String) -> [String] = { _ in Self.names + ["Germany", "germany", "United States"] }
        for round in 0..<30_000 {
            let text = round < 4 ? ["", " ", "\r\n", "'"][round] : Self.text(&r)
            let query = ConnectionQuery.parse(text), reference = ReferenceConnectionQuery.parse(text)
            guard query.alternatives.count == reference.alternatives.count, zip(query.alternatives, reference.alternatives).allSatisfy(same),
                  query.key == reference.key, query.text == reference.text, query.needsNames == reference.needsNames else {
                Issue.record("\(text.debugDescription)\nSwift: \(reference.alternatives)\nRust: \(query.alternatives)"); return
            }
            let completions = ConnectionQuery.completions(for: text, values: { values($0.rawValue) })
                .filter { completion in !Self.newFields.contains { completion.label.hasSuffix("\($0):") } }.map { [$0.label, $0.text] }
            let expectedCompletions = ReferenceConnectionQuery.completions(for: text, values: { values($0.rawValue) }).map { [$0.label, $0.text] }
            if completions != expectedCompletions { Issue.record("\(text.debugDescription)\nSwift: \(expectedCompletions)\nRust: \(completions)"); return }

            let shows = r.pick(4) != 0, interface = r.pick(2) == 0
            let resolved = ["10.1.2.3": "edge.cdn.Example.com", "nonsense": "kraków.example"]
            let context = ConnectionQuery.Context(showLocations: shows, searchesInterface: interface, ruleNames: [Self.ruleID: "Block Kraków"],
                                                  listNames: [Self.listID: "Known Trackers"], resolvedHosts: resolved)
            let before = ReferenceConnectionQuery.Context(showLocations: shows, searchesInterface: interface, ruleNames: context.ruleNames,
                                                          listNames: context.listNames, resolvedHosts: resolved)
            for _ in 0..<8 {
                let connection = Self.connection(&r)
                let expected = reference.matches(connection, in: before)
                if query.matches(connection, in: context) != expected { Issue.record("\(text.debugDescription) should be \(expected) for \(connection)"); return }
                if reference.terms.count == 1, let term = reference.terms.first {
                    let field = term.field?.rawValue ?? "word"
                    if expected != term.isNegated { hits[field, default: 0] += 1 } else { misses[field, default: 0] += 1 }
                }
            }
        }
        let fields = ConnectionQuery.Field.allCases.map(\.rawValue).filter { !Self.newFields.contains($0) } + ["word"]
        #expect(fields.filter { hits[$0, default: 0] < 3 || misses[$0, default: 0] < 3 } == [])
    }
}
