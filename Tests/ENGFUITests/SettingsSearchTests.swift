import Foundation
import Testing
@testable import ENGFUI

@MainActor
@Suite("Settings search") struct SettingsSearchTests {
    private typealias Entry = SettingsSearch.Entry

    @Test func findsByEveryWordIgnoringCaseAndAccentsBestFirst() {
        let entries = [
            Entry(tab: .protection, section: "Filtering", label: "Block connections outside a VPN", kind: .setting),
            Entry(tab: .protection, section: "DNS Protection", label: "DNS Protection", kind: .section),
            Entry(tab: .protection, section: "DNS Protection", label: "Block DNS over HTTPS", kind: .setting),
            Entry(tab: .general, section: "Menu Bar", label: "Show network speed", kind: .setting),
        ]
        #expect(SettingsSearch.results(for: "dns", in: entries).map(\.label) == ["DNS Protection", "Block DNS over HTTPS"])
        #expect(SettingsSearch.results(for: "BLOCK vpn", in: entries).map(\.label) == ["Block connections outside a VPN"])
        #expect(SettingsSearch.results(for: "méñu", in: entries).map(\.label) == ["Show network speed"])
        #expect(SettingsSearch.results(for: "  ", in: entries).isEmpty)
        #expect(SettingsSearch.results(for: "general speed", in: entries).count == 1)
    }

    @Test func theIndexCoversTheWindow() {
        let index = SettingsSearch.index
        #expect(index.count > 200)
        for tab in SettingsTab.allCases { #expect(index.contains { $0.tab == tab }, "no entry for \(tab)") }
        #expect(Set(index.map(\.id)).count == index.count)
    }

    @Test func theIndexIsUpToDate() throws {
        let folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../Sources/ENGFUI/Screens/Settings").standardizedFileURL
        let sheets: Set<String> = ["OnboardingSheet.swift", "ConfigurationHistorySheet.swift", "KeyedBackupSheet.swift",
                                   "LegalNoticeSheet.swift", "SettingsIndex.swift", "SettingsSearch.swift"]
        let files = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" && !sheets.contains($0.lastPathComponent) }
        let source = try files.map { try String(contentsOf: $0, encoding: .utf8) }.joined(separator: "\n")
        let indexed = Set(SettingsSearch.index.map(\.label))

        for entry in SettingsSearch.index {
            #expect(source.contains("\"\(entry.label)\""), "stale index entry: \(entry.label)")
            if entry.kind == .section { #expect(source.contains(".settingsAnchor(\"\(entry.label)\")"), "no anchor: \(entry.label)") }
        }
        let toggle = try Regex(#"\b(?:Toggle|Picker|Stepper)\(\s*"((?:[^"\\]|\\.)*)""#)
        for match in source.matches(of: toggle) {
            guard let label = match.output[1].substring.map(String.init), !label.contains("\\(") else { continue }
            #expect(indexed.contains(label) || SettingsSearch.unindexed.contains(label),
                    "not in the index, run scripts/build-settings-index.py: \(label)")
        }
    }
}
