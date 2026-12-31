import Foundation
import Testing
@testable import ENGFUI

@MainActor @Suite("The language of eNGF") struct AppLanguageTests {
    @Test func aChoiceIsReadBackAndSystemRemovesIt() throws {
        let name = "engf-language-\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        let codes = ["en", "pl", "zh-Hans"]
        #expect(AppLanguage.chosen(in: defaults, domain: name, among: codes) == nil)
        AppLanguage.choose("pl", in: defaults)
        #expect(AppLanguage.chosen(in: defaults, domain: name, among: codes) == "pl")
        defaults.set(["en-PL", "pl"], forKey: "AppleLanguages")
        #expect(AppLanguage.chosen(in: defaults, domain: name, among: codes) == "en")
        for written in ["zh-Hans", "zh-Hans-CN", "zh-CN"] {
            AppLanguage.choose(written, in: defaults)
            #expect(AppLanguage.chosen(in: defaults, domain: name, among: codes) == "zh-Hans", "\(written)")
        }
        AppLanguage.choose(nil, in: defaults)
        #expect(AppLanguage.chosen(in: defaults, domain: name, among: codes) == nil)
    }
}
