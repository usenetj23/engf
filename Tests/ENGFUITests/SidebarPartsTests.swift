import Foundation
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Sidebar parts") struct SidebarPartsTests {
    @Test func groupsAreOrderedBySortOrderThenName() {
        let groups = [RuleGroup(name: "b", sortOrder: 1), RuleGroup(name: "z", sortOrder: 0), RuleGroup(name: "a", sortOrder: 1)]
        #expect(RuleGroupOrder.sorted(groups).map(\.name) == ["z", "a", "b"])
    }

    @Test func aChevronIsOpenOnlyWhileItsListIsDrawn() {
        func row(_ isCurrent: Bool, _ isExpanded: Bool) -> SidebarDisclosure { SidebarDisclosure(isCurrent: isCurrent, isExpanded: isExpanded) }
        #expect(row(true, true).isOpen && !row(false, true).isOpen && !row(true, false).isOpen && !row(false, false).isOpen)
        #expect(!row(true, true).expandedAfterPress && row(true, false).expandedAfterPress)
        #expect(row(false, true).expandedAfterPress && row(false, false).expandedAfterPress)
    }

    @Test func promptNamesAreTrimmedAndBlankOnesRefused() {
        #expect(SidebarGroupPrompt.acceptedName("  Work \n") == "Work")
        #expect(SidebarGroupPrompt.acceptedName(" \n\t") == nil)
    }

    @Test func promptTitlesAndStartingName() {
        let group = RuleGroup(name: "Home")
        #expect(SidebarGroupPrompt.rename(group).initialName == "Home")
        #expect(SidebarGroupPrompt.rename(group).confirmTitle == "Rename")
        #expect(SidebarGroupPrompt.rename(group).id == group.id.uuidString)
        #expect(SidebarGroupPrompt.newRuleGroup.initialName.isEmpty)
        #expect(SidebarGroupPrompt.newRuleGroup.confirmTitle == "Create" && SidebarGroupPrompt.newAppGroup.confirmTitle == "Create")
        #expect(SidebarGroupPrompt.newRuleGroup.title == "New Rule Group")
        #expect(SidebarGroupPrompt.newAppGroup.title == "New Application Group")
        #expect(SidebarGroupPrompt.newRuleGroup.id != SidebarGroupPrompt.newAppGroup.id)
    }

    @Test func deletionMessageCountsTheRules() {
        #expect(SidebarGroupPrompt.deletionMessage(ruleCount: 0) == "The group is empty. This can't be undone.")
        #expect(SidebarGroupPrompt.deletionMessage(ruleCount: 1) == "This also deletes its 1 rule. This can't be undone.")
        #expect(SidebarGroupPrompt.deletionMessage(ruleCount: 3) == "This also deletes its 3 rules. This can't be undone.")
    }

    @Test func dropTargetIsClearedOnlyByTheRowHoldingIt() {
        var target: UUID?
        let binding = Binding(get: { target }, set: { target = $0 })
        let first = UUID(), second = UUID()
        SidebarDrop.track(hovering: true, row: first, target: binding)
        SidebarDrop.track(hovering: true, row: second, target: binding)
        SidebarDrop.track(hovering: false, row: first, target: binding)
        #expect(target == second)
        SidebarDrop.track(hovering: false, row: second, target: binding)
        #expect(target == nil)
    }
}

@Suite("Problem report text") struct ProblemReportTextTests {
    private let report = ProblemReport(appVersion: "1.0 (2)", macOSVersion: "15.3", mac: "Mac14,2, Apple silicon", filter: "Filter off: not protecting")

    @Test func factsAndEmailBodyKeepTheirLayout() {
        #expect(report.facts == "eNGF: 1.0 (2)\nmacOS: 15.3\nMac: Mac14,2, Apple silicon\nFilter: Filter off: not protecting")
        #expect(report.emailBody == "What happened:\n\n\nSteps to reproduce:\n\n\n" + report.facts)
    }

    @Test func diagnosticsPutTheLogUnderAHeading() {
        #expect(report.diagnostics(log: ["a", "b"]) == report.facts + "\n\nLog of the eNGF app, last 30 minutes:\na\nb")
    }

    @Test func issueURLCarriesTheDescriptionCutToItsLimit() throws {
        var described = report
        described.happened = String(repeating: "x", count: 2_500)
        let url = try #require(described.issueURL(base: URL(string: "https://github.com/o/r/issues/new?labels=bug")!))
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        #expect(items.first?.name == "labels")
        #expect(items.first { $0.name == "what-happened" }?.value?.count == 2_000)
        #expect(report.issueURL(base: URL(string: "https://github.com/o/r/issues/new")!)?.query?.contains("what-happened") == false)
    }

    @Test func versionTextWithoutAShortVersion() {
        #expect(ProblemReport.appVersionText(["CFBundleVersion": "9"]) == "build 9")
        #expect(ProblemReport.appVersionText(["CFBundleShortVersionString": "2.0"]) == "2.0")
    }

    @Test func donationAndTrimmedDestinations() {
        let set = ReportDestinations(infoDictionary: ["ENGFDonateURL": " https://example.org/donate ", "ENGFSupportEmail": " a@b.c "])
        #expect(set.donateURL?.absoluteString == "https://example.org/donate")
        #expect(set.supportEmail == "a@b.c")
        #expect(ReportDestinations(infoDictionary: ["ENGFDonateURL": "http://example.org"]).donateURL == nil)
    }
}
