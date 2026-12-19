import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Settings texts") struct SettingsTextsTests {
    @Test func tabsKeepTheirTitlesSymbolsAndOrder() {
        #expect(SettingsTab.allCases.map(\.title) == ["General", "Protection", "Alerts", "Intelligence", "Locations", "Privacy & Data", "Permissions", "Diagnostics"])
        #expect(SettingsTab.allCases.map(\.symbolName) == ["gearshape", "shield.lefthalf.filled", "bell.badge", "brain", "globe.americas", "hand.raised", "lock.shield", "stethoscope"])
        #expect(SettingsTab(rawValue: "data") == .data)
    }

    @Test func historyChoicesKeepAStoredOddValue() {
        #expect(HistoryRetention.choices(keeping: 30) == [7, 30, 90, 180, 365])
        #expect(HistoryRetention.choices(keeping: 14) == [7, 14, 30, 90, 180, 365])
        #expect([1, 7, 180, 365].map(HistoryRetention.title) == ["1 day", "7 days", "6 months", "1 year"])
    }

    @Test func importSummaryCountsWhatWasAdded() {
        #expect(RulesImportText.summary(addedRules: 1, addedGroups: 0, skippedRules: 0, note: nil) == "Added 1 rule.")
        #expect(RulesImportText.summary(addedRules: 3, addedGroups: 1, skippedRules: 2, note: "Checked.")
                == "Added 3 rules and 1 group. Skipped 2 that you already have. Checked.")
        #expect(RulesImportText.summary(addedRules: 0, addedGroups: 2, skippedRules: 0, note: nil) == "Added 0 rules and 2 groups.")
    }

    @Test func openSnitchImportNamesFiveSkippedFiles() {
        #expect(RulesImportText.openSnitch(added: 1, duplicates: 0, skipped: [])
                == "Added 1 rule to OpenSnitch Import, unapproved until you look at them.")
        let skipped = (1...7).map { "r\($0), bad" }
        #expect(RulesImportText.openSnitch(added: 2, duplicates: 3, skipped: skipped)
                == "Added 2 rules to OpenSnitch Import, unapproved until you look at them. 3 you already have. Not imported (7): "
                + "r1, bad; r2, bad; r3, bad; r4, bad; r5, bad; and 2 more.")
        #expect(RulesImportText.openSnitch(added: 0, duplicates: 0, skipped: ["a, b"]).hasSuffix(" Not imported (1): a, b."))
    }

    @Test func revealShowsTheDatabaseElseItsFolder() {
        let database = URL(fileURLWithPath: "/data/eNGF/engf.sqlite")
        let folder = database.deletingLastPathComponent()
        #expect(DataFolderReveal(database: database) { _ in true } == .selectDatabase(database))
        #expect(DataFolderReveal(database: database) { $0 == folder } == .openFolder(folder))
        #expect(DataFolderReveal(database: database) { _ in false } == .nothingSaved)
    }

    @Test func aFailureBecomesANotice() {
        struct Broken: LocalizedError { var errorDescription: String? { "broken" } }
        #expect(SettingsNotice.failure("Title") {} == nil)
        let notice = SettingsNotice.failure("Title") { throw Broken() }
        #expect(notice?.title == "Title" && notice?.message == "broken")
    }

    @Test func coordinatesUseAPointAndHemispheres() {
        #expect(LocationTexts.coordinates(GeoPoint(longitude: 13.404, latitude: 52.52)) == "52.52° N, 13.40° E")
        #expect(LocationTexts.coordinates(GeoPoint(longitude: -70.5, latitude: -33.45)) == "33.45° S, 70.50° W")
    }

    @Test func locationServicesStatusIsEmptyWhileARowExplains() {
        #expect(LocationTexts.locationServices(nil) == "Locating…")
        #expect(LocationTexts.locationServices(.notDetermined) == "Waiting for permission")
        #expect(LocationTexts.locationServices(.denied) == nil)
    }

    @Test func versionShowsTheBuildOnlyWhenItDiffers() {
        #expect(AboutSection.versionText(short: "1.2", build: "34") == "Version 1.2 (34)")
        #expect(AboutSection.versionText(short: "1.2", build: "1.2") == "Version 1.2")
        #expect(AboutSection.versionText(short: nil, build: "34") == "Build 34")
        #expect(AboutSection.versionText(short: nil, build: nil) == "Development build")
    }

    @Test func revertDurationsReadInSecondsOrMinutes() {
        #expect([30, 60, 120].map(ProtectionSettings.durationTitle) == ["30 seconds", "1 minute", "2 minutes"])
    }

    @Test func everyServerScopeHasATitle() {
        let scopes: [AlertDecision.ServerScope] = [.host, .domain, .any, .subnet, .localNetwork, .group(UUID())]
        #expect(scopes.map(QuickDecisionsSection.scopeTitle) == ["This server", "The whole domain", "Any server", "The subnet", "The local network", "A host group"])
    }
}
