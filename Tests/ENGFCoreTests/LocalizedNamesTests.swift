import Testing
@testable import ENGFCore

@Suite struct LocalizedNamesTests {
    private func inPolish<T>(_ body: () -> T) -> T { Localization.$taskLanguage.withValue("pl", operation: body) }

    @Test func numbersFollowTheLanguage() {
        #expect(Formatting.count(1_204) == "1,204")
        #expect(inPolish { Formatting.count(1_204) } == "1204")
        #expect(inPolish { Formatting.count(48_112) } == "48\u{a0}112")
        #expect(inPolish { Formatting.count(-1_000_005) } == "-1\u{a0}000\u{a0}005")
        #expect(Formatting.bytes(2_400_000) == "2.4 MB")
        #expect(inPolish { Formatting.bytes(2_400_000) } == "2,4 MB")
    }

    @Test func countriesAreShownInTheLanguageAndKeptInEnglish() {
        let berlin = GeoLocation(city: "Berlin", country: "Germany", countryCode: "DE", latitude: 52.5, longitude: 13.4, region: "Berlin")
        #expect(berlin.countryTitle == "Germany" && berlin.longName == "Berlin, Germany" && berlin.placeName == "Berlin, Germany")
        inPolish {
            #expect(berlin.countryTitle == "Niemcy" && berlin.longName == "Berlin, Niemcy" && berlin.placeName == "Berlin, Niemcy")
            #expect(berlin.country == "Germany")
            #expect(GeoLocation(country: "Germany", countryCode: "DE", latitude: 0, longitude: 0).shortName == "Niemcy")
            #expect(GeoLocation(city: "Singapore", country: "Singapore", countryCode: "SG", latitude: 1.3, longitude: 103.8).placeName == "Singapur")
            #expect(GeoLocation.local.countryTitle == "Sieć lokalna")
            #expect(GeoLocation(country: "Nowhere", countryCode: "??", latitude: 0, longitude: 0).countryTitle == "Nowhere")
        }
    }

    @Test func theSearchFindsACountryByBothNames() {
        let geo = GeoLocation(country: "Germany", countryCode: "DE", latitude: 0, longitude: 0)
        let c = Connection(app: Fx.slack, endpoint: Endpoint(host: "example.com", ip: "203.0.113.24", port: 443, transport: .tcp, geo: geo),
                           verdict: Verdict(action: .allow, source: .oneTimeDecision, reason: ""))
        let context = ConnectionQuery.Context()
        inPolish {
            for text in ["country:Niemcy", "country:Germany", "country:de", "niemcy", "germany"] {
                let query = ConnectionQuery.parse(text), history = SearchHistory()
                #expect(query.matches(c, in: context), "\(text)")
                #expect(history.narrowed(ConnectionList([c]), by: query, in: context).count == 1, "\(text) in the history")
            }
            let inTheLog = ["Niemcy", "Germany"].map { SearchCore.logBytes([[.init(field: .country, value: $0, isNegated: false)]]) }
            #expect(inTheLog[0] == inTheLog[1])
            #expect(!ConnectionQuery.parse("country:Francja").matches(c, in: context))
        }
        #expect(!ConnectionQuery.parse("country:Niemcy").matches(c, in: context))
    }

    @Test func builtInNamesAreShownInTheLanguageAndKeptInEnglish() {
        var group = RuleGroup(name: "My Rules")
        #expect(inPolish { group.title } == "Moje reguły")
        #expect(group.title == "My Rules")
        #expect(inPolish { group.name } == "My Rules")
        group.name = "Biuro Rules"
        #expect(inPolish { group.title } == "Biuro Rules")
        #expect(inPolish { BuiltInNames.profile("Default") } == "Domyślny")
        #expect(inPolish { BuiltInNames.profile("Praca") } == "Praca")
    }

    @Test func everyAuditEventHasPolish() {
        for title in AuditEventTitles.all where !title.contains(StoredTemplate.slot) {
            #expect(inPolish { shown(title) } != title || ["Program", "Widget"].contains(title), "\(title)")
        }
    }
}
