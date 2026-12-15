import Foundation
import Testing
@testable import ENGFCore

@Suite("Menu bar panel sections") struct MenuBarSectionTests {
    @Test func standardLayoutIsTheOriginalPanel() {
        #expect(AppSettings().menuBarSections == .standard)
        #expect(MenuBarSectionLayout.standard.enabled == [.activity, .recentDenials, .figures, .profile])
        #expect(Set(MenuBarSectionLayout.standard.items.map(\.section)) == Set(MenuBarSection.allCases))
    }

    @Test func orderAndEnablementSurviveTheCodec() throws {
        var layout = MenuBarSectionLayout.standard
        layout.setEnabled(.topApps, true)
        layout.setEnabled(.activity, false)
        layout.move(from: IndexSet(integer: 4), to: 0)
        let back = try JSONDecoder().decode(MenuBarSectionLayout.self, from: JSONEncoder().encode(layout))
        #expect(back == layout)
        #expect(back.enabled == [.topApps, .recentDenials, .figures, .profile])
    }

    @Test func moveFollowsListOnMove() {
        var layout = MenuBarSectionLayout.standard
        layout.move(from: IndexSet(integer: 0), to: 3)
        #expect(layout.items.prefix(3).map(\.section) == [.recentDenials, .figures, .activity])
        layout.move(from: IndexSet(integer: 2), to: 0)
        #expect(layout.items.first?.section == .activity)
    }

    @Test func unknownDuplicateAndMissingEntriesAreRepaired() throws {
        let json = #"{"items":[{"section":"findings","isEnabled":true},{"section":"hologram","isEnabled":true},{"section":"findings","isEnabled":false}]}"#
        let layout = try JSONDecoder().decode(MenuBarSectionLayout.self, from: Data(json.utf8))
        #expect(layout.items.first == .init(.findings, isEnabled: true))
        #expect(layout.items.count == MenuBarSection.allCases.count)
        #expect(layout.enabled == [.findings, .activity, .recentDenials, .figures, .profile])
        let damaged = try JSONDecoder().decode(MenuBarSectionLayout.self, from: Data(#"{"items":5}"#.utf8))
        #expect(damaged == .standard)
    }

    @Test func settingsWithoutTheKeyOrWithJunkReadAsStandard() throws {
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(AppSettings())) as? [String: Any])
        json["menuBarSections"] = nil
        #expect(try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: json)).menuBarSections == .standard)
        json["menuBarSections"] = "junk"
        #expect(try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: json)).menuBarSections == .standard)
    }

    @Test func backupRoundTripKeepsTheChoice() async throws {
        let source = try Store(location: .memory)
        try await source.save(groups: [RuleGroup(name: "Mine")])
        var settings = AppSettings()
        settings.menuBarSections.setEnabled(.blockedToday, true)
        settings.menuBarSections.move(from: IndexSet(integer: 7), to: 1)
        try await source.saveAppSettings(settings)
        let data = try await source.backup().encoded()
        let target = try Store(location: .memory)
        try await target.restore(SettingsBackup.decode(data))
        #expect(try await target.loadAppSettings().menuBarSections == settings.menuBarSections)
        #expect(AppSettings().keepingLocal(from: settings).menuBarSections == AppSettings().menuBarSections)
    }
}
