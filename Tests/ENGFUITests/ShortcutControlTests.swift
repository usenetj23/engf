import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Shortcuts switches") struct ShortcutControlTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private func allow(_ m: AppModel) { m.updateSettings { $0.shortcutsMayLowerProtection = true } }

    @Test func ruleGroupsAndSeparatorsNeedPermissionBothWays() throws {
        let m = try model()
        let group = m.addGroup(name: "Work")
        let separator = m.addSeparator(name: "Office", color: .blue)
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.runShortcut(.setRuleGroup(group.id, false)) }
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.runShortcut(.setSeparator(separator.id, false)) }
        allow(m)
        try m.runShortcut(.setRuleGroup(group.id, false))
        try m.runShortcut(.setSeparator(separator.id, false))
        #expect(m.group(id: group.id)?.isEnabled == false && m.ruleSeparators.first?.isActive == false)
        try m.runShortcut(.setRuleGroup(group.id, true))
        #expect(m.group(id: group.id)?.isEnabled == true)
    }

    @Test func turningABlocklistOnIsFreeAndOffIsNot() throws {
        let m = try model()
        let list = Blocklist(name: "Mine", summary: "", source: .remote(url: URL(string: "https://lists.invalid/a.txt")!),
                             entries: [], updatedAt: Date(), sortOrder: 0)
        m.blocklists = [list]
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.runShortcut(.setBlocklist(list.id, false)) }
        m.toggleBlocklist(list.id)
        try m.runShortcut(.setBlocklist(list.id, true))
        #expect(m.blocklists.first?.isEnabled == true)
    }

    @Test func automaticProfileSwitchingNeedsPermission() throws {
        let m = try model()
        #expect(m.settings.switchProfilesAutomatically)
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.runShortcut(.setAutomaticProfiles(false)) }
        allow(m)
        try m.runShortcut(.setAutomaticProfiles(false))
        #expect(!m.settings.switchProfilesAutomatically)
    }

    @Test(arguments: [ShortcutAction.setRuleGroup(UUID(), true), .setSeparator(UUID(), true), .setBlocklist(UUID(), true)])
    func somethingThatIsGoneIsReported(action: ShortcutAction) throws {
        let m = try model()
        allow(m)
        #expect(throws: ShortcutError.unknownItem) { try m.runShortcut(action) }
    }

    @Test func theHostsFileNeedsPermissionAndAKnownVersion() async throws {
        let m = try model()
        let profile = try #require(m.addHostsProfile(name: "Lab", content: "127.0.0.1 localhost\n"))
        await #expect(throws: ShortcutError.loweringNotAllowed) { _ = try await m.shortcutHosts(profile.id) }
        allow(m)
        await #expect(throws: ShortcutError.unknownItem) { _ = try await m.shortcutHosts(UUID()) }
        #expect(m.activeHostsProfile == nil)
    }

    @Test func updatingWithNothingSubscribedSaysSo() async throws {
        let m = try model()
        #expect(try await m.shortcutUpdateBlocklists(nil).isEmpty)
        await #expect(throws: ShortcutError.unknownItem) { _ = try await m.shortcutUpdateBlocklists(UUID()) }
    }
}
