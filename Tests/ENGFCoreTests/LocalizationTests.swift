import Foundation
import Testing
@testable import ENGFCore

private final class TestAnchor {}

@Suite("Localization") struct LocalizationTests {
    private func strings(in language: String) throws -> Bundle {
        let catalog = try #require(Localization.resourceBundle(named: "eNGF_ENGFCore", near: TestAnchor.self))
        return try #require(catalog.url(forResource: language, withExtension: "lproj").flatMap(Bundle.init(url:)))
    }

    @Test(arguments: [(1, "1 reguła"), (2, "2 reguły"), (5, "5 reguł"), (12, "12 reguł"), (22, "22 reguły"), (25, "25 reguł")])
    func polishCountsUseTheirForm(count: Int, expected: String) throws {
        #expect(String(localized: "\(count) rules", bundle: try strings(in: "pl"), locale: Locale(identifier: "pl")) == expected)
    }

    @Test(arguments: [("es", 0, "0 reglas"), ("es", 1, "1 regla"), ("es", 2, "2 reglas"), ("fr", 0, "0 règle"), ("fr", 1, "1 règle"), ("fr", 2, "2 règles"),
                      ("de", 0, "0 Regeln"), ("de", 1, "1 Regel"), ("de", 2, "2 Regeln"), ("it", 0, "0 regole"), ("it", 1, "1 regola"), ("it", 2, "2 regole"),
                      ("zh-Hans", 1, "1条规则"), ("zh-Hans", 2, "2条规则")])
    func countsUseTheFormOfTheLanguage(language: String, count: Int, expected: String) throws {
        #expect(String(localized: "\(count) rules", bundle: try strings(in: language), locale: Locale(identifier: language)) == expected)
    }

    @Test(arguments: ["pl", "es", "fr", "de", "it", "zh-Hans"])
    func aStoredTextIsShownInEachLanguage(language: String) {
        let reason = "Protection is paused until 14:30, so every connection is allowed"
        let text = Localization.$taskLanguage.withValue(language) { shown(reason) }
        #expect(text != reason && text.contains("14:30"))
    }

    @Test(arguments: ["pl", "es", "fr", "de", "it", "zh-Hans"])
    func whatARestoreWeakensIsToldInEachLanguage(language: String) {
        let text = Localization.$taskLanguage.withValue(language) { RestoreFinding.deniesLeftOut(3) }
        #expect(text != "without some of its Deny rules for programs, for lack of room (3)" && text.contains("3"))
    }

    @Test func englishKeepsOneAndMany() throws {
        let english = try strings(in: "en")
        #expect(String(localized: "\(1) rules", bundle: english) == "1 rule")
        #expect(String(localized: "\(2) rules", bundle: english) == "2 rules")
    }

    @Test func aHintForTranslatorsIsNotShown() throws {
        #expect(String(localized: "Open##state", bundle: try strings(in: "en")) == "Open")
        #expect(String(localized: "Open##state", bundle: try strings(in: "pl")) == "Otwarte")
    }

    private static let languages: [String: Set<String>] = [
        "pl": ["one", "few", "many", "other"], "es": ["one", "other"], "fr": ["one", "other"], "de": ["one", "other"], "it": ["one", "other"], "zh-Hans": ["other"],
    ]

    @Test(arguments: languages.keys.sorted(), ["Sources/ENGFCore/Resources", "Sources/ENGFUI/Resources", "Sources/eNGF"])
    func aLanguageIsComplete(language: String, folder: String) throws {
        let forms = try #require(Self.languages[language])
        let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appending(path: folder + "/Localizable.xcstrings"))
        let catalog = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let texts = try #require(catalog["strings"] as? [String: [String: Any]])
        #expect(texts.count > 100)
        var missing: [String] = []
        for (key, text) in texts where !key.isEmpty && text["shouldTranslate"] as? Bool != false {
            guard text["extractionState"] as? String != "stale" else { Issue.record("no longer in the code: \(key)"); continue }
            let translated = (text["localizations"] as? [String: Any])?[language] as? [String: Any]
            guard let translated else { missing.append(key); continue }
            for plural in Self.plurals(in: translated) {
                #expect(Set(plural.keys) == forms, "forms of \(key)")
            }
            guard translated["substitutions"] == nil, translated["variations"] == nil else { continue }
            let value = (translated["stringUnit"] as? [String: Any])?["value"] as? String ?? ""
            #expect(!value.isEmpty && Self.values(of: value) == Self.values(of: key), "values of \(key)")
            #expect(value.rangeOfCharacter(from: CharacterSet(charactersIn: "\u{2013}\u{2014}\u{00B7}\u{2022}")) == nil, "dash in \(value)")
        }
        #expect(missing.isEmpty, "\(missing.count) texts without \(language), such as \(missing.sorted().prefix(5))")
    }

    private static func plurals(in node: Any) -> [[String: Any]] {
        guard let node = node as? [String: Any] else { return [] }
        return node.flatMap { name, value in name == "plural" ? [value as? [String: Any] ?? [:]] : plurals(in: value) }
    }

    private static func values(of text: String) -> [String] {
        text.replacing("%%", with: "").matches(of: /%(?:\d+\$)?(@|lld|llu|lf)/).map { String($0.output.1) }.sorted()
    }
}
