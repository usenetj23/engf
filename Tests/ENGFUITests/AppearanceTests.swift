import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Appearance") struct AppearanceTests {
    @Test func followsTheSystemByDefaultAndEarlierSettingsStillDecode() throws {
        #expect(AppSettings().appearance == .system)
        let old = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"ratesInBits":true}"#.utf8))
        #expect(old.appearance == .system && old.ratesInBits)
        let unknown = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"appearance":"sepia"}"#.utf8))
        #expect(unknown.appearance == .system)
    }

    @Test func theChoiceIsSavedAndHandedToTheApp() throws {
        let m = AppModel(store: try Store(location: .memory))
        var applied: [AppearanceChoice] = []
        m.onAppearanceChanged = { applied.append($0) }
        m.updateSettings(by: .user) { $0.appearance = .light }
        m.updateSettings(by: .user) { $0.appearance = .light }
        m.updateSettings(by: .user) { $0.appearance = .dark }
        #expect(applied == [.light, .dark])
        let round = try JSONDecoder().decode(AppSettings.self, from: try JSONEncoder().encode(m.settings))
        #expect(round.appearance == .dark)
    }

    @Test func itStaysWithThisMacOnRestoreAndSync() {
        var theirs = AppSettings(); theirs.appearance = .dark
        var mine = AppSettings(); mine.appearance = .light
        #expect(theirs.keepingLocal(from: mine).appearance == .light)
    }
}
