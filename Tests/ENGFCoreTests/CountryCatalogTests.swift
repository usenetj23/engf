import Foundation
import Testing
@testable import ENGFCore

@Suite("Country catalog") struct CountryCatalogTests {
    @Test func listsCountriesByNameWithTwoLetterCodes() throws {
        let all = CountryCatalog.all
        #expect(all.count > 200)
        #expect(all.allSatisfy { $0.code.count == 2 && $0.code == $0.code.uppercased() && !$0.name.isEmpty })
        #expect(Set(all.map(\.code)).count == all.count)
        #expect(all.map(\.name) == all.map(\.name).sorted { $0.localizedStandardCompare($1) == .orderedAscending })
        #expect(all.first { $0.code == "PL" }?.name == "Poland")
        #expect(all.contains { $0.code == "XK" })
        for notACountry in ["EU", "UN", "EZ", "ZZ", "QO"] { #expect(!all.contains { $0.code == notACountry }, "\(notACountry)") }
    }

    @Test func offersOnlyCountriesTheBundledDatabaseHolds() throws {
        let database = try Data(contentsOf: GeoIPTests.countryDB)
        let missing = CountryCatalog.all.map(\.code).filter { database.range(of: Data([0x42]) + Data($0.utf8)) == nil }
        #expect(missing.isEmpty, "\(missing)")
    }

    @Test func searchesByNameOrCodeAndNamesUnknownCodesByThemselves() {
        #expect(CountryCatalog.matching("pol").contains { $0.code == "PL" })
        #expect(CountryCatalog.matching("de").contains { $0.code == "DE" })
        #expect(CountryCatalog.matching("").count == CountryCatalog.all.count)
        #expect(CountryCatalog.name(of: "pl") == "Poland")
        #expect(CountryCatalog.name(of: "Q1") == "Q1")
    }
}
