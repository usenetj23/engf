import Foundation
import Testing
@testable import ENGFCore

@Suite("Country catalog") struct CountryCatalogTests {
    @Test func listsCountriesByNameWithTwoLetterCodes() throws {
        let all = CountryCatalog.all
        #expect(all.count > 200)
        #expect(all.allSatisfy { $0.code.count == 2 && $0.code == $0.code.uppercased() && !$0.name.isEmpty })
        #expect(Set(all.map(\.code)).count == all.count)
        let offered = CountryCatalog.matching("").map(\.name)
        #expect(offered == offered.sorted { $0.localizedStandardCompare($1) == .orderedAscending })
        #expect(all.first { $0.code == "PL" }?.name == "Poland")
        #expect(all.contains { $0.code == "XK" })
        for notACountry in ["EU", "UN", "EZ", "ZZ", "QO"] { #expect(!all.contains { $0.code == notACountry }, "\(notACountry)") }
    }

    @Test func offersOnlyCountriesTheBundledDatabaseHolds() throws {
        let database = try Data(contentsOf: GeoIPTests.countryDB)
        let missing = CountryCatalog.all.map(\.code).filter { database.range(of: Data([0x42]) + Data($0.utf8)) == nil }
        #expect(missing.isEmpty, "\(missing)")
    }

    @Test func namesFollowTheLanguageAndStoredNamesStayEnglish() {
        Localization.$taskLanguage.withValue("pl") {
            #expect(CountryCatalog.name(of: "DE") == "Niemcy")
            #expect(CountryCatalog.storedName(of: "DE") == "Germany")
            #expect(CountryCatalog.shownNames("Germany, Poland") == "Niemcy, Polska")
            #expect(CountryCatalog.shownNames("Germany, Nowhere") == nil)
            #expect(CountryCatalog.matching("niem").map(\.code) == ["DE"])
            #expect(CountryCatalog.matching("german").map(\.code) == ["DE"])
        }
    }

    @Test func searchesByNameOrCodeAndNamesUnknownCodesByThemselves() {
        #expect(CountryCatalog.matching("pol").contains { $0.code == "PL" })
        #expect(CountryCatalog.matching("de").contains { $0.code == "DE" })
        #expect(CountryCatalog.matching("").count == CountryCatalog.all.count)
        #expect(CountryCatalog.name(of: "pl") == "Poland")
        #expect(CountryCatalog.name(of: "Q1") == "Q1")
    }
}
