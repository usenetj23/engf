import Foundation
import Testing
@testable import ENGFUI
@testable import ENGFCore

@Suite("Importing OpenSnitch rules into the model") @MainActor struct OpenSnitchImportModelTests {
    func doc(_ host: String, action: String = "deny") -> Data {
        Data("{\"name\":\"n\",\"enabled\":true,\"action\":\"\(action)\",\"duration\":\"always\",\"operator\":{\"type\":\"simple\",\"operand\":\"dest.host\",\"data\":\"\(host)\"}}".utf8)
    }

    @Test func rulesGoIntoTheirOwnGroupUnapproved() {
        let m = AppModel.preview
        let s = m.importOpenSnitchRules(from: [doc("a.example.com"), doc("b.example.com")])
        #expect(s.added == 2 && s.skipped.isEmpty)
        let group = m.groups.first { $0.name == AppModel.openSnitchGroupName }
        #expect(group != nil && m.rules.filter { $0.groupID == group?.id }.allSatisfy(\.isUnapproved))
    }

    @Test func importingTheSameFilesAgainAddsNothing() {
        let m = AppModel.preview
        m.importOpenSnitchRules(from: [doc("a.example.com")])
        let before = (m.rules.count, m.groups.count)
        let s = m.importOpenSnitchRules(from: [doc("a.example.com")])
        #expect(s.added == 0 && s.duplicates == 1 && (m.rules.count, m.groups.count) == before)
    }

    @Test func oneUndoTakesTheWholeImportBack() throws {
        let m = AppModel(store: try Store(location: .memory))
        m.bootstrapDefaults()
        m.isLoaded = true
        m.observeRuleChange()
        let group = m.addGroup(name: AppModel.openSnitchGroupName)
        let before = m.rules.count
        let s = m.importOpenSnitchRules(from: [doc("a.example.com"), doc("b.example.com"), doc("c.example.com")])
        #expect(s.added == 3 && m.rules.filter { $0.groupID == group.id }.map(\.sortOrder) == [0, 1, 2])
        m.undoRuleChange()
        #expect(m.rules.count == before)
    }

    @Test func aRefusedImportLeavesNoEmptyGroup() {
        let m = AppModel.preview, groups = m.groups
        m.isSetupLost = true
        #expect(m.importOpenSnitchRules(from: [doc("a.example.com")]).added == 0 && m.groups == groups && m.lastError != nil)
    }

    @Test func nothingConvertibleLeavesNoEmptyGroup() {
        let m = AppModel.preview
        let groups = m.groups.count
        let s = m.importOpenSnitchRules(from: [Data("nope".utf8)])
        #expect(s.added == 0 && s.skipped.count == 1 && m.groups.count == groups)
    }
}
