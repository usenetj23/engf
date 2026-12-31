import Foundation
import Testing
@testable import ENGFCore

private final class TestAnchor {}

@Suite("Stored text") struct StoredTextTests {
    private func matcher() throws -> StoredText {
        let catalog = try #require(Localization.resourceBundle(named: "eNGF_ENGFCore", near: TestAnchor.self))
        let polish = try #require(catalog.url(forResource: "pl", withExtension: "lproj").flatMap(Bundle.init(url:)))
        let texts = ["%lld rules": ["%lld rule", "%lld rules"], "%@ made %lld calls": ["%@ made %lld calls"],
                     "%2$@ to %1$@": ["%2$@ to %1$@"], "Fixed at 100%%.": ["Fixed at 100%%."]]
        return StoredText(modules: [(try JSONEncoder().encode(texts), polish)], locale: Locale(identifier: "pl"))
    }

    @Test(arguments: [("1 rule", "1 reguła"), ("3 rules", "3 reguły"), ("25 rules", "25 reguł")])
    func aCountTakesItsForm(english: String, polish: String) throws {
        #expect(try matcher().shown(english) == polish)
    }

    @Test func valuesAreReadBackAndKnownOnesAreTranslated() throws {
        let matcher = try matcher()
        #expect(matcher.shown("curl made 7 calls") == "curl made 7 calls")
        #expect(matcher.shown("3 rules to 5 rules") == "3 reguły to 5 reguł")
        #expect(matcher.shown("Nothing is known about this") == "Nothing is known about this")
        #expect(matcher.shown("Fixed at 100%.") == "Fixed at 100%.")
    }

    @Test func linesAreShownOneByOne() throws {
        #expect(try matcher().shown("3 rules\nnotes of the user") == "3 reguły\nnotes of the user")
    }

    @Test func sentencesKeepTheirFullStops() throws {
        #expect(try matcher().shown("Fixed at 100%. 3 rules. A note") == "Fixed at 100%. 3 reguły. A note")
    }

    @Test(.timeLimit(.minutes(5))) func aNameMadeToBeSlowIsShown() throws {
        let name = String(repeating: "a made 5 calls to ", count: 20_000)
        #expect(try matcher().shown(name) == name)
        #expect(try matcher().shown("3 rules to \u{301}x") == "3 reguły to \u{301}x")
    }

    @Test func englishIsLeftAlone() {
        #expect(Localization.$taskLanguage.withValue("en") { shown("3 rules") } == "3 rules")
        #expect(Localization.$taskLanguage.withValue("pl") { Localization.inEnglish { stored("\(3) rules") } } == "3 rules")
    }
}
