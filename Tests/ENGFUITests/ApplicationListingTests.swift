import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Application listing") struct ApplicationListingTests {
    private static let tool = AppIdentity(name: "tool", path: "/usr/local/bin/tool", signing: CodeSigning(kind: .unsigned))

    private static func listing(_ model: AppModel, scope: UUID? = nil, filter: ApplicationFilter = .all) -> ApplicationListing {
        let all = model.applications()
        return ApplicationListing(all: all, found: all, scope: .init(id: scope, groups: model.appGroups), filter: filter, tls: { _ in nil })
    }

    @Test func filtersNarrowAndTheSubtitleCountsWhatIsShown() {
        let m = T.model()
        m.handle(.opened(T.flow(Self.tool, host: "x.example", ip: "203.0.113.9", action: .deny)))
        m.refreshConnections()
        let everything = Self.listing(m)
        #expect(everything.rows.count == 3 && everything.subtitle == "3 applications" && !everything.canWiden)
        let unsigned = Self.listing(m, filter: .unsigned)
        #expect(unsigned.rows.map(\.name) == ["tool"] && unsigned.subtitle == "1 of 3 applications" && unsigned.canWiden)
        #expect(Set(Self.listing(m, filter: .denied).rows.map(\.name)) == ["Browser", "tool"])
        #expect(Self.listing(m, filter: .withRules).rows.isEmpty)
        #expect(Self.listing(m, filter: .oldTLS).emptyReason(search: "") == "No application matches the “Old TLS” filter.")
        #expect(Self.listing(m).emptyReason(search: "zzz") == "Nothing matches “zzz”.")
    }

    @Test func sidebarGroupsNameTheScreen() {
        let m = T.model()
        let chat = m.addAppGroup(name: "Chat apps", members: [T.slack.ref()])
        let group = Self.listing(m, scope: chat.id)
        #expect(group.scope.name == "Chat apps" && group.rows.map(\.name) == ["Slack"] && group.canWiden)
        #expect(Self.listing(m, scope: chat.id, filter: .denied).emptyReason(search: "") == "No application of “Chat apps” is listed with this filter.")
        let automatic = Self.listing(m, scope: AutomaticAppGroup.unsigned.id)
        #expect(automatic.scope.name == "Unsigned" && automatic.rows.isEmpty)
        #expect(Self.listing(m, scope: UUID()).scope.name == nil)
    }

    @Test func oneApplicationIsSingular() {
        let m = AppModel.preview
        m.handle(.opened(T.flow(T.slack, host: "a.example", ip: "203.0.113.1")))
        m.refreshConnections()
        #expect(Self.listing(m).subtitle == "1 application")
    }

    @Test func signaturesSortAppleFirstAndUnsignedLast() {
        let ranks = [CodeSigning.apple, .developer("Example", team: "T"), .adHoc, CodeSigning(kind: .unsigned)].map { SigningStyle($0).rank }
        #expect(ranks == [0, 1, 2, 3])
        #expect(SigningStyle(.developer("Example Inc", team: "T")).label == "Example Inc")
        #expect(SigningStyle(CodeSigning(kind: .developerID)).label == "Developer ID")
    }

    @Test func decisionTextNamesTheApplication() {
        let deny = AppDecisionRequest(app: T.slack, action: .deny)
        #expect(DecisionText.title(deny) == "Deny all connections from Slack?" && DecisionText.button(deny) == "Deny Slack")
        let allow = AppDecisionRequest(app: T.slack, action: .allow)
        #expect(DecisionText.title(allow) == "Allow all connections from Slack?" && DecisionText.button(allow) == "Allow Slack")
        let m = AppModel.preview
        #expect(DecisionText.message(allow, model: m).hasPrefix("This adds the rule"))
        m.setAppWideDecision(.allow, for: T.slack)
        #expect(DecisionText.message(allow, model: m).hasPrefix("This updates your existing rule for Slack"))
    }

    @Test func lastActivityReadsAsAgoExceptNow() {
        let now = Date()
        #expect(InspectedTrafficCard.lastActivity(nil) == "Never")
        #expect(InspectedTrafficCard.lastActivity(now, now: now) == "now")
        #expect(InspectedTrafficCard.lastActivity(now.addingTimeInterval(-600), now: now).hasSuffix(" ago"))
    }

    @Test func ruleCaptionMarksAGroupThatIsOff() {
        var group = RuleGroup(name: "Work")
        let rule = Rule(action: .allow, condition: RuleCondition(), groupID: group.id)
        #expect(InspectedRuleLine.caption(rule, group: group) == "Work, \(rule.lifetime.title), 0 matches")
        group.isEnabled = false
        #expect(InspectedRuleLine.caption(rule, group: group).hasPrefix("Work (off), "))
        #expect(InspectedRuleLine.caption(rule, group: nil) == "\(rule.lifetime.title), 0 matches")
    }
}

@MainActor
@Suite("Application groups sheet") struct AppGroupSheetLogicTests {
    @Test func freshNamesSkipTakenOnes() {
        #expect(AppGroupSheetLogic.freshName(among: []) == "New Group")
        let taken = ["New Group", "New Group 2"].map { AppGroup(name: $0, members: []) }
        #expect(AppGroupSheetLogic.freshName(among: taken) == "New Group 3")
        #expect(AppGroupSheetLogic.freshName(among: [AppGroup(name: "New Group 2", members: [])]) == "New Group")
    }

    @Test func membershipIsAddedOnceAndRemoved() {
        let app = AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app/Contents/MacOS/Chat", signing: .apple)
        let empty = AppGroup(name: "G", members: [])
        let joined = empty.including(app, true)
        #expect(joined.members.count == 1 && joined.including(app, true).members.count == 1)
        #expect(joined.including(app, false).members.isEmpty && empty.members.isEmpty)
    }

    @Test func candidatesSortByNameAndShareNamesByFolder() {
        let a = AppIdentity(name: "node", path: "/opt/b/node", signing: .adHoc)
        let b = AppIdentity(name: "node", path: "/opt/a/node", signing: .adHoc)
        let c = AppIdentity(name: "Zed", path: "/Applications/Zed", signing: .adHoc)
        let d = AppIdentity(name: "app 10", path: "/x/10", signing: .adHoc)
        let e = AppIdentity(name: "app 9", path: "/x/9", signing: .adHoc)
        let group = AppGroup(name: "G", members: [c.ref()])
        let sorted = AppGroupSheetLogic.candidates([a, c, d, b, e], outside: group)
        #expect(sorted.map(\.path) == ["/x/9", "/x/10", "/opt/a/node", "/opt/b/node"])
        #expect(AppGroupSheetLogic.menuTitles(sorted) == ["app 9", "app 10", "node (/opt/a)", "node (/opt/b)"])
    }

    @Test func typedTagsSplitOnCommasSemicolonsAndLines() {
        #expect(AppGroup.typedTags("work, chat;home\nlab") == ["work", " chat", "home", "lab"])
    }

    @Test func deletingWordsCountTheRules() {
        #expect(AppGroupSheetLogic.deleteButton(rules: 0) == "Delete Group")
        #expect(AppGroupSheetLogic.deleteButton(rules: 1) == "Delete Group and 1 Rule")
        #expect(AppGroupSheetLogic.deleteButton(rules: 2) == "Delete Group and 2 Rules")
        #expect(AppGroupSheetLogic.deleteMessage(rules: 0) == "The applications in it are not affected.")
        #expect(AppGroupSheetLogic.deleteMessage(rules: 1).hasPrefix("1 rule targets this group") && AppGroupSheetLogic.deleteMessage(rules: 1).contains("so it is deleted"))
        #expect(AppGroupSheetLogic.deleteMessage(rules: 3).contains("so they are deleted"))
    }

    @Test func selectionMovesToTheNeighbourAfterDeleting() {
        let groups = ["A", "B"].map { AppGroup(name: $0, members: []) }
        #expect(AppGroupSheetLogic.selectionAfterDeleting(at: 0, remaining: groups) == groups[0].id)
        #expect(AppGroupSheetLogic.selectionAfterDeleting(at: 5, remaining: groups) == groups[1].id)
        #expect(AppGroupSheetLogic.selectionAfterDeleting(at: nil, remaining: []) == nil)
    }
}
