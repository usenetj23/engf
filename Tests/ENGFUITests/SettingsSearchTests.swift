import Foundation
import Testing
@testable import ENGFUI
import ENGFCore

@MainActor
@Suite("Settings search") struct SettingsSearchTests {
    private typealias Entry = SettingsSearch.Entry

    @Test func findsByEveryWordIgnoringCaseAndAccentsBestFirst() {
        let entries = [
            Entry(tab: .protection, section: "VPN", label: "Block connections outside a VPN", kind: .setting),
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
                                   "LegalNoticeSheet.swift", "SettingsIndex.swift", "SettingsSearch.swift",
                                   "SettingsSearchGates.swift"]
        let files = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "swift" && !sheets.contains($0.lastPathComponent) }
        let source = try files.map { try String(contentsOf: $0, encoding: .utf8) }.joined(separator: "\n")
        let indexed = Set(SettingsSearch.index.map(\.label))

        for entry in SettingsSearch.index {
            #expect(source.contains("\"\(entry.label)\"") || source.contains("\"\(entry.label)##"), "stale index entry: \(entry.label)")
            if entry.kind == .section { #expect(source.contains(".settingsAnchor(\"\(entry.label)\")"), "no anchor: \(entry.label)") }
        }
        let toggle = try Regex(#"\b(?:Toggle|Picker|Stepper)\(\s*(?:tr\(\s*)?"((?:[^"\\]|\\.)*)""#)
        for match in source.matches(of: toggle) {
            guard let label = match.output[1].substring.map(String.init), !label.contains("\\(") else { continue }
            #expect(indexed.contains(label) || SettingsSearch.unindexed.contains(label),
                    "not in the index, run scripts/build-settings-index.py: \(label)")
        }
    }

    @Test func everyGateNamesAnEntryOfTheIndex() {
        let ids = Set(SettingsSearch.index.map(\.id))
        let sections = Set(SettingsSearch.index.map { "\($0.tab.rawValue)|\($0.section)" })
        for (key, gate) in SettingsSearch.gates {
            #expect(ids.contains(key) || sections.contains(key), "gate for nothing in the index: \(key)")
            if let target = gate.redirect {
                #expect(SettingsSearch.index.contains { $0.tab == target.tab && $0.label == target.label }, "no redirect target: \(key)")
            }
        }
    }

    static let harmlessConditions: Set<String> = [
        "part != .ai", "part != .reputation", "part == nil",
        "model.offersFilterReinstall", "model.loginItemStatus == .requiresApproval", "model.uninstaller != nil",
        "let updater = model.softwareUpdater", "updater.hasBetaVersions", "let version = updater.readyVersion",
        "let url = ReportDestinations.main.donateURL", "!model.trackerCatalog.isEmpty",
        "model.extensionHealth.lastSeen != nil", "model.resyncFilter != nil", "!(let pause = model.pause)",
        "!(model.alertFeedback.marks.isEmpty)", "model.canDownloadCityDatabase", "let last = model.settings.reportLastRun",
        "let folder = model.dailyBackupsFolder", "model.notificationAccess == .notDetermined",
        "model.wifiNameAccess == .notDetermined", "model.hostsCanWrite", "!(model.hostsCanWrite)", "check == .prompt",
        "let until = model.networkDNSUntil", "!(let until = model.networkDNSUntil)", "let preset = resolverPreset",
        "case .waiting = model.systemDNSState",
        "!model.settings.ruleSyncFolders.isEmpty", "WebhookDispatcher.target(for: model.settings.webhookURL) == .telegram",
        "model.settings.homeLocationSource == .locationServices",
    ]

    @Test func everyConditionalRowHasAGate() {
        #expect(!SettingsSearch.conditional.isEmpty)
        let byID = Dictionary(SettingsSearch.index.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        for (id, condition) in SettingsSearch.conditional {
            guard let entry = byID[id] else {
                Issue.record("conditional entry not in the index: \(id)")
                continue
            }
            if SettingsSearch.gate(of: entry) != nil { continue }
            let parts = condition.components(separatedBy: " && ").flatMap { $0.components(separatedBy: ", ") }
            let open = parts.filter { !Self.harmlessConditions.contains($0) }
            #expect(open.isEmpty, "add a gate in SettingsSearchGates.swift for \(id) (shown when \(open.joined(separator: ", ")))")
        }
    }

    @Test func aHiddenKeySectionLeadsToTheProviderAndASavedKeyToItself() {
        var settings = AppSettings()
        let off = SettingsSearch.Scope(features: FeatureAvailability(), settings: settings)
        let first = SettingsSearch.results(for: "Shodan", scope: off).first
        #expect(first?.label == "Threat Intelligence")
        #expect(!SettingsSearch.results(for: "Shodan", scope: off).contains { $0.section == "Shodan" || $0.section == "Accounts" })

        settings.shodanAPIKey = "x"
        var features = FeatureAvailability()
        features.shodan = true
        let keyed = SettingsSearch.results(for: "Shodan", scope: .init(features: features, settings: settings))
        #expect(keyed.first?.section == "Shodan")
    }

    @Test func noResultLeadsToAHiddenRow() {
        let off = SettingsSearch.Scope(features: FeatureAvailability(), settings: AppSettings())
        for word in ["syslog", "evidence", "capture", "exit", "encrypted", "location", "folder", "drop"] {
            for entry in SettingsSearch.results(for: word, scope: off) {
                #expect(SettingsSearch.gate(of: entry)?.shows(off) ?? true, "\(word) leads to hidden \(entry.id)")
            }
        }
        #expect(SettingsSearch.results(for: "Packet Capture Access", scope: off).isEmpty)
        #expect(SettingsSearch.results(for: "Syslog format", scope: off).map(\.label) == ["Forwarding and Audit"])
    }
}

