import Foundation
import Testing
@testable import ENGFCore

@Suite("Connection search") struct ConnectionSearchTests {
    private let app = AppIdentity(name: "Slack", bundleID: "com.tinyspeck.slack", path: "/Applications/Slack.app", signing: .adHoc)

    private func connection(
        host: String? = "wss.chat.example.com",
        ip: String = "203.0.113.24",
        port: UInt16 = 443,
        transport: TransportProtocol = .tcp,
        country: String = "Germany",
        countryCode: String = "DE",
        city: String = "Frankfurt am Main",
        direction: TrafficDirection = .outgoing,
        action: RuleAction = .allow
    ) -> Connection {
        let geo = GeoLocation(city: city, country: country, countryCode: countryCode, latitude: 50.1, longitude: 8.7)
        let endpoint = Endpoint(host: host, ip: ip, port: port, transport: transport, geo: geo)
        let verdict = Verdict(action: action, source: .oneTimeDecision, reason: "test")
        return Connection(app: app, endpoint: endpoint, direction: direction, verdict: verdict)
    }

    private func matches(_ query: String, _ connection: Connection, showLocations: Bool = true) -> Bool {
        ConnectionQuery.parse(query).matches(connection, in: .init(showLocations: showLocations))
    }

    @Test func parsesQuotesNegationAndUnknownFieldsAsText() {
        let query = ConnectionQuery.parse("app:\"Google Chrome\" -host:ads.example \"new york\" -zzz mystery:value dir:in")

        #expect(query.terms.count == 6)
        #expect(query.terms[0].field == .app && query.terms[0].value == "Google Chrome" && !query.terms[0].isNegated)
        #expect(query.terms[1].field == .host && query.terms[1].value == "ads.example" && query.terms[1].isNegated)
        #expect(query.terms[2].field == nil && query.terms[2].value == "new york" && !query.terms[2].isNegated)
        #expect(query.terms[3].field == nil && query.terms[3].value == "zzz" && query.terms[3].isNegated)
        #expect(query.terms[4].field == nil && query.terms[4].value == "mystery:value" && !query.terms[4].isNegated)
        #expect(query.terms[5].field == .dir && query.terms[5].value == "in")

        let singleQuoted = ConnectionQuery.parse("city:'New York'")
        #expect(singleQuoted.terms[0].field == .city && singleQuoted.terms[0].value == "New York")

        let quotedUnknown = ConnectionQuery.parse("\"mystery:value\"")
        #expect(quotedUnknown.terms[0].field == nil && quotedUnknown.terms[0].value == "mystery:value")

        let spacedFieldValue = ConnectionQuery.parse("app: \"Google Chrome\"")
        #expect(spacedFieldValue.terms.count == 1 && spacedFieldValue.terms[0].value == "Google Chrome")

        let apostrophe = ConnectionQuery.parse("app:McDonald's")
        #expect(apostrophe.terms[0].value == "McDonald's")
    }

    @Test func matchesEveryStructuredField() {
        let c = connection()

        #expect(matches("app:slack", c))
        #expect(matches("app:com.tinyspeck", c))
        #expect(matches("host:example.com", c))
        #expect(matches("host:chat.example.com", c))
        #expect(matches("host:chat.example.c", c))
        #expect(!matches("host:example.com", connection(host: "notexample.com")))
        #expect(!matches("host:example.com", connection(host: "example.com.evil.net")))
        #expect(!matches("host:example.com", connection(host: "example.company.io")))
        #expect(matches("-host:example.com", connection(host: "example.com.evil.net")))
        #expect(matches("ip:203.0.113.24", c))
        #expect(matches("ip:203.0.113.0/24", c))
        #expect(!matches("ip:198.51.100.0/24", c))
        #expect(matches("port:443", c))
        #expect(matches("port:https", c))
        #expect(matches("proto:tcp", c))
        #expect(matches("proto:TCP", c))
        #expect(matches("country:DE", c))
        #expect(matches("country:germany", c))
        #expect(matches("country:ger", c))
        #expect(matches("city:frankfurt", c))
        let sweden = connection(country: "Sweden", countryCode: "SE", city: "Stockholm")
        #expect(!matches("country:DE", sweden) && !matches("country:den", sweden) && matches("-country:DE", sweden))
        let us = connection(country: "United States", countryCode: "US", city: "Ashburn")
        #expect(matches("country:US", us) && matches("country:states", us) && matches("country:\"united states\"", us))
        #expect(!matches("country:US", connection(country: "Russia", countryCode: "RU", city: "Moscow")))
        #expect(matches("verdict:allow", c))
        #expect(matches("dir:out", c))
        #expect(matches("dir:outgoing", c))
        #expect(!matches("dir:in", c))

        let incoming = connection(ip: "198.51.100.7", port: 53, transport: .udp,
                                  country: "Ireland", countryCode: "IE", city: "Dublin",
                                  direction: .incoming, action: .deny)
        #expect(matches("ip:198.51.100.0/24 port:53 proto:udp", incoming))
        #expect(matches("country:ie city:dublin verdict:deny dir:in", incoming))
        #expect(!matches("verdict:allow", incoming))

        var asked = c
        asked.verdict = Verdict(action: .ask, source: .modeDefault(.alert), reason: "test")
        #expect(matches("verdict:ask", asked))
    }

    @Test func combinesTermsWithANDAndNegation() {
        let c = connection()

        #expect(matches("app:slack host:example.com -port:80", c))
        #expect(matches("slack frankfurt -verdict:deny", c))
        #expect(!matches("app:slack port:53", c))
        #expect(!matches("app:other", c))
        #expect(!matches("-app:slack", c))
        #expect(matches("-app:safari", c))
        #expect(!matches("app:slack -country:DE", c))
        #expect(matches("app:slack -country:IE", c))
    }

    @Test func quotesGroupPhrasesAndUnknownFieldsRemainSearchableText() {
        let c = connection()

        #expect(matches("\"Frankfurt am Main\"", c))
        #expect(matches("city:\"Frankfurt am Main\"", c))
        #expect(matches("'Frankfurt am Main'", c))
        #expect(!matches("mystery:value", c))
        #expect(matches("-mystery:value", c))

        let ipv6 = connection(host: nil, ip: "2001:db8::1")
        #expect(matches("2001:db8::1", ipv6))
        #expect(matches("-2001:db8::2", ipv6))
    }

    @Test func bareWordsKeepOriginalFieldsAndSubstringBehavior() {
        let c = connection()

        #expect(matches("frankfurt", c))
        #expect(matches("https", c))
        #expect(matches("203.0.113", c))
        #expect(matches("wss.chat", c))
        #expect(!matches("berlin", c))
    }

    @Test func locationOperatorsRespectShowLocations() {
        let c = connection()

        #expect(!matches("country:DE", c, showLocations: false))
        #expect(!matches("city:Frankfurt", c, showLocations: false))
        #expect(!matches("frankfurt", c, showLocations: false))
        #expect(matches("app:slack", c, showLocations: false))
    }

    @Test func ruleAndListMatchTheNameThatDecided() {
        let ruleID = UUID(), listID = UUID()
        let context = ConnectionQuery.Context(ruleNames: [ruleID: "Block Chat Uploads"], listNames: [listID: "Known Trackers"])
        var byRule = connection(action: .deny)
        byRule.verdict = Verdict(action: .deny, source: .rule(ruleID), reason: "test")
        var byList = connection(action: .deny)
        byList.verdict = Verdict(action: .deny, source: .blocklist(id: listID, entry: "example.com"), reason: "test")

        #expect(ConnectionQuery.parse("rule:\"chat uploads\"").matches(byRule, in: context))
        #expect(!ConnectionQuery.parse("rule:chat").matches(byList, in: context))
        #expect(ConnectionQuery.parse("list:trackers").matches(byList, in: context))
        #expect(!ConnectionQuery.parse("list:trackers").matches(byRule, in: context))
        #expect(ConnectionQuery.parse("-list:trackers").matches(byRule, in: context))
        #expect(!ConnectionQuery.parse("rule:chat").matches(byRule, in: ConnectionQuery.Context()))
        #expect(ConnectionQuery.parse("rule:x").needsNames && !ConnectionQuery.parse("app:x").needsNames)
        #expect(!matches("verdict:ask", connection()) && !matches("verdict:ask", connection(action: .deny)))
    }

    @Test func completesFieldNamesThenValues() {
        let values: (ConnectionQuery.Field) -> [String] = { field in
            switch field {
            case .country: ["Germany", "United States", "germany", "Ireland"]
            case .app: ["Google Chrome", "Slack"]
            default: []
            }
        }
        #expect(ConnectionQuery.completions(for: "slack co", values: values).map(\.text) == ["slack country:"])
        #expect(ConnectionQuery.completions(for: "c", values: values).map(\.label) == ["country:", "city:"])
        #expect(ConnectionQuery.completions(for: "-ve", values: values).map(\.text) == ["-verdict:"])
        let countries = ConnectionQuery.completions(for: "slack country:", values: values)
        #expect(countries.map(\.label) == ["country:Germany", "country:\"United States\"", "country:Ireland"])
        #expect(countries[0].text == "slack country:Germany ")
        #expect(ConnectionQuery.completions(for: "country:land", values: values).map(\.label) == ["country:Ireland"])
        #expect(ConnectionQuery.completions(for: "country:e", values: values).map(\.label) == ["country:Germany", "country:\"United States\"", "country:Ireland"])
        #expect(ConnectionQuery.completions(for: "app:\"Goo", values: values).map(\.text) == ["app:\"Google Chrome\" "])
        #expect(ConnectionQuery.completions(for: "slack ", values: values).isEmpty)
        #expect(ConnectionQuery.completions(for: "zzz", values: values).isEmpty)
        #expect(ConnectionQuery.completions(for: "", values: values).isEmpty)
    }

    @Test func narrowsByNetworkInterfaceStateAndPerson() {
        var local = connection(host: nil, ip: "192.168.1.9"), remote = connection(host: nil, ip: "198.51.100.9")
        local.interface = NetworkInterface(name: "en14", kind: .ethernet)
        remote.interface = NetworkInterface(name: "utun4", kind: .vpn)
        local.app.userID = getuid(); remote.app.userID = 0
        func found(_ text: String) -> [Bool] { let query = ConnectionQuery.parse(text); return [query.matches(local), query.matches(remote)] }
        for text in ["network:lan", "lan", "interface:lan", "-network:internet", "!wan", "interface:en14", "interface:ethernet", "user:me"] {
            #expect(found(text) == [true, false], "\(text)")
        }
        for text in ["!lan", "-lan", "network:!lan", "interface:!lan", "network:internet", "NOT lan", "interface:vpn", "user:system", "interface:!en14"] {
            #expect(found(text) == [false, true], "\(text)")
        }
        remote.endpoint.onLocalSubnet = true
        #expect(found("lan") == [true, true])
        for text in ["\"lan\"", "app:\"!x\"", "\"!x\"", "!lan"] {
            let query = ConnectionQuery.parse(text)
            #expect(ConnectionQuery.parse(query.key).terms == query.terms, "\(text)")
        }
    }

    @Test func aWordIsLookedForInTheValues() {
        let values: [ConnectionQuery.Field: [String]] = [.app: ["Safari", "Slack"], .interface: ["en0"], .country: ["Poland"]]
        func labels(_ text: String) -> [String] {
            let found = ConnectionQuery.completions(for: text, across: [.network, .app, .interface, .country]) { field in
                ConnectionQuery.candidates(field.fixedValues ?? values[field] ?? [])
            }
            return found.map(\.label)
        }
        #expect(labels("saf") == ["app:Safari"])
        #expect(labels("lan") == ["network:lan", "country:Poland"])
        #expect(labels("!lan") == ["-network:lan", "-country:Poland"])
        #expect(labels("networ") == ["network:"])
        #expect(labels("interface:") == ["interface:en0"])
        #expect(labels("network:!l") == ["-network:lan", "-network:loopback"])
        #expect(labels("cit") == [])
    }

    @Test func hostAndBareWordsFindTheReverseDNSName() {
        let c = connection(host: nil, ip: "198.51.100.9")
        let context = ConnectionQuery.Context(resolvedHosts: ["198.51.100.9": "edge.cdn.example.net"])
        #expect(ConnectionQuery.parse("host:cdn.example.net").matches(c, in: context))
        #expect(ConnectionQuery.parse("edge.cdn").matches(c, in: context))
        #expect(!ConnectionQuery.parse("host:cdn.example.net").matches(c))
    }

    @Test func emptySearchMatchesEverything() {
        let query = ConnectionQuery.parse("  \n\t")
        #expect(query.isEmpty)
        #expect(query.matches(connection()))
    }

    @Test func aTermStillBeingTypedSearchesNothingYet() {
        #expect(ConnectionQuery.parse("app:").key == ConnectionQuery.parse("").key)
        #expect(ConnectionQuery.parse("slack -").key == ConnectionQuery.parse("slack").key)
        #expect(ConnectionQuery.parse("  app:Slack  ").key == "app:Slack")
        #expect(ConnectionQuery.parse("-app:Slack").key == "-app:Slack")
    }

    @Test func orSeparatesAlternativesAndNotNegates() {
        let q = ConnectionQuery.parse("app:slack AND port:443 OR NOT verdict:allow")
        #expect(q.alternatives.map { $0.map(\.text) } == [["app:slack", "port:443"], ["-verdict:allow"]])
        #expect(q.key == "app:slack port:443 OR -verdict:allow")
        #expect(ConnectionQuery.parse("or").terms.map(\.value) == ["or"])
        #expect(ConnectionQuery.parse("-OR").terms.map(\.text) == ["-OR"])
        #expect(ConnectionQuery.parse("OR slack OR OR").key == "slack")
        #expect(ConnectionQuery.parse("NOT NOT slack").key == "slack")
        #expect(ConnectionQuery.parse("AND").isEmpty)
    }

    @Test func quotesKeepOperatorsMinusAndFieldsAsWords() {
        #expect(ConnectionQuery.parse("slack \"OR\" mail").alternatives.map { $0.map(\.value) } == [["slack", "OR", "mail"]])
        #expect(ConnectionQuery.parse("\"NOT\" slack").terms.map(\.isNegated) == [false, false])
        #expect(ConnectionQuery.parse("\"AND\"").terms.map(\.value) == ["AND"])
        let minus = ConnectionQuery.parse("\"-x\"").terms
        #expect(minus.map(\.value) == ["-x"] && minus.map(\.isNegated) == [false])
        #expect(ConnectionQuery.parse("-\"x\"").terms.map(\.isNegated) == [true])
        #expect(ConnectionQuery.parse("\"app:chrome\"").terms.map(\.field) == [nil])
        #expect(ConnectionQuery.parse("\"app:chrome\"").key != ConnectionQuery.parse("app:chrome").key)
        for text in ["\"OR\"", "\"-x\"", "\"app:chrome\"", "NOT \"OR\"", "a \"NOT\" b"] {
            let q = ConnectionQuery.parse(text)
            #expect(ConnectionQuery.parse(q.key).key == q.key && ConnectionQuery.parse(q.key).terms == q.terms, "\(text)")
        }
    }

    @Test func eitherAlternativeMatches() {
        let slack = Connection(app: AppIdentity(name: "Slack", bundleID: "com.example.slack", path: "/Applications/Slack.app", signing: .adHoc),
                               endpoint: Endpoint(host: "a.example", ip: "203.0.113.1", port: 443, transport: .tcp),
                               verdict: Verdict(action: .allow, source: .oneTimeDecision, reason: "x"))
        #expect(ConnectionQuery.parse("app:mail OR app:slack").matches(slack))
        #expect(!ConnectionQuery.parse("app:mail OR verdict:deny").matches(slack))
        #expect(!ConnectionQuery.parse("NOT app:slack").matches(slack))
        #expect(ConnectionQuery.parse("app:slack AND port:443").matches(slack))
    }
}
