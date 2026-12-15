import Carbon.HIToolbox
import Foundation
import Testing
@testable import ENGFCore

@Suite("Panel shortcut") struct PanelShortcutTests {
    @Test("presets map to Carbon key codes and modifiers") func mapping() {
        #expect(PanelShortcut.controlOptionCommandN.keyCode == UInt32(kVK_ANSI_N))
        #expect(PanelShortcut.controlOptionCommandE.keyCode == UInt32(kVK_ANSI_E))
        #expect(PanelShortcut.controlOptionSpace.keyCode == UInt32(kVK_Space))
        let all = UInt32(controlKey | optionKey | cmdKey)
        #expect(PanelShortcut.controlOptionCommandN.modifiers == all)
        #expect(PanelShortcut.controlOptionCommandE.modifiers == all)
        #expect(PanelShortcut.controlOptionSpace.modifiers == UInt32(controlKey | optionKey))
    }

    @Test("off registers nothing") func off() {
        #expect(PanelShortcut.off.keyCode == nil)
        #expect(PanelShortcut.off.modifiers == 0)
        #expect(AppSettings().panelShortcut == .off)
    }

    @Test("presets are distinct and survive a round trip") func roundTrip() throws {
        let pairs = PanelShortcut.allCases.map { "\($0.keyCode ?? 0)-\($0.modifiers)" }
        #expect(Set(pairs).count == PanelShortcut.allCases.count)
        var settings = AppSettings()
        settings.panelShortcut = .controlOptionSpace
        let back = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
        #expect(back.panelShortcut == .controlOptionSpace)
    }

    @Test("an unknown stored value falls back to off") func unknown() throws {
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(AppSettings())) as! [String: Any]
        json["panelShortcut"] = "hyperF"
        let back = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(back.panelShortcut == .off)
    }
}
