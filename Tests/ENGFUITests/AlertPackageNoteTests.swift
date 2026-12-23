import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Alert package note") struct AlertPackageNoteTests {
    private let python = PackageOrigin(manager: .homebrew, name: "python@3.15", version: "3.15.3", installedAt: Date(timeIntervalSince1970: 1_785_483_181))

    @Test func saysWhereTheProgramIsAndWhichVersionsTheRulesName() {
        #expect(AlertPackageNote.explanation(python, earlier: ["3.15.2"], isChanged: false)
                == "This program is in Homebrew's folder for python@3.15 3.15.3. Your rules name 3.15.2.")
        let both = AlertPackageNote.explanation(python, earlier: ["3.15.1", "3.15.2"], isChanged: false) ?? ""
        #expect(both.hasSuffix("Your rules name 3.15.1 and 3.15.2."))
        #expect(!both.contains("updated") && !both.contains("installed"))
    }

    @Test func aProgramChangedInPlaceGivesTheReceiptsDate() throws {
        let text = try #require(AlertPackageNote.explanation(python, earlier: [], isChanged: true))
        #expect(text.hasPrefix("This program is in Homebrew's folder for python@3.15 3.15.3, with an install receipt dated "))
        let port = PackageOrigin(manager: .macPorts, name: "jq", version: "1.8.2_1")
        #expect(AlertPackageNote.explanation(port, earlier: ["1.8.1"], isChanged: true) == "MacPorts' registry lists this file under jq 1.8.2_1.")
        #expect(AlertPackageNote.explanation(port, earlier: ["1.8.1"], isChanged: false) == nil)
    }

    @Test func saysNothingWithoutAPackageOrAChange() {
        #expect(AlertPackageNote.explanation(nil, earlier: ["3.15.2"], isChanged: true) == nil)
        #expect(AlertPackageNote.explanation(python, earlier: [], isChanged: false) == nil)
    }
}
