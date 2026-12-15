import Foundation
import Testing
@testable import ENGFCore

struct HelperCoverageTests {
    private static let team = "TEAM000001"
    private let signed = CodeSigning(kind: .developerID, teamID: team)
    private let other = CodeSigning(kind: .developerID, teamID: "OTHER00002")

    private let editor = AppRef(name: "Editor", bundleID: "com.example.editor", teamID: team, identifyBy: .signature)
    private var starter: ResponsibleApp {
        ResponsibleApp(name: "Editor", bundleID: "com.example.editor", path: "/Applications/Editor.app/Contents/MacOS/Editor", signing: signed)
    }

    private func started(_ signing: CodeSigning, by starter: ResponsibleApp) -> AppIdentity {
        var app = AppIdentity(name: "tool", path: "/opt/tool", signing: signing)
        app.responsible = starter
        return app
    }

    private func tool(_ signing: CodeSigning) -> AppIdentity {
        AppIdentity(name: "git", path: "/Applications/Editor.app/Contents/Resources/git", signing: signing,
                    containerBundleID: "com.example.editor")
    }

    private func matched(_ app: AppIdentity, action: RuleAction = .allow, helpers: Bool = true, anyProgram: Bool = false) -> Bool {
        let group = RuleGroup(name: "g")
        var rule = Rule(action: action, condition: RuleCondition(app: .app(editor)), groupID: group.id)
        rule.coversHelpers = helpers
        var configuration = RuleEngine.Configuration(rules: [rule], groups: [group])
        configuration.helpersAnyProgram = anyProgram
        let request = ConnectionRequest(app: app, host: nil, ip: "203.0.113.1", port: 443)
        return RuleEngine(configuration).evaluate(request).matchedRuleID == rule.id
    }

    @Test func allowReachesHelpersOfTheSameDeveloperOnly() {
        #expect(matched(started(signed, by: starter)))
        #expect(matched(tool(signed)))
        #expect(!matched(started(other, by: starter)))
        #expect(!matched(started(.adHoc, by: starter)))
        #expect(!matched(tool(.adHoc)))
        #expect(!matched(started(signed, by: starter), helpers: false))
    }

    @Test func everythingItStartsNeedsTheStarterToBeProven() {
        #expect(matched(started(.adHoc, by: starter), anyProgram: true))
        #expect(!matched(tool(.adHoc), anyProgram: true))
        var fake = starter
        fake.signing = .adHoc
        #expect(!matched(started(.adHoc, by: fake), anyProgram: true))
    }

    @Test func denyAndAskReachEveryHelper() {
        #expect(matched(started(.adHoc, by: starter), action: .deny))
        #expect(matched(started(other, by: starter), action: .ask))
        #expect(!matched(started(.adHoc, by: starter), action: .deny, helpers: false))
    }

    @Test func aRuleForTheProgramItselfBeatsOneItInherits() {
        let group = RuleGroup(name: "g")
        var parent = Rule(action: .deny, condition: RuleCondition(app: .app(editor)), groupID: group.id)
        parent.coversHelpers = true
        let own = Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: "tool", path: "/opt/tool", identifyBy: .path))),
                       groupID: group.id)
        let engine = RuleEngine(RuleEngine.Configuration(rules: [parent, own], groups: [group]))
        let request = ConnectionRequest(app: started(signed, by: starter), host: nil, ip: "203.0.113.1", port: 443)
        #expect(engine.evaluate(request).matchedRuleID == own.id)
        #expect(engine.needsResponsibleApp)
    }

    @Test func anInheritedDenyBeatsASharedSystemHelpersOwnAllow() {
        let group = RuleGroup(name: "g")
        var parent = Rule(action: .deny, condition: RuleCondition(app: .app(editor)), groupID: group.id)
        parent.coversHelpers = true
        let webKit = AppRef(name: "com.apple.WebKit.Networking", bundleID: "com.apple.WebKit.Networking", identifyBy: .signature)
        let own = Rule(action: .allow, condition: RuleCondition(app: .app(webKit)), groupID: group.id)
        var helper = AppIdentity(name: "com.apple.WebKit.Networking", bundleID: "com.apple.WebKit.Networking",
                                 path: "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking",
                                 signing: CodeSigning(kind: .appleSystem, teamID: nil))
        helper.responsible = starter
        let engine = RuleEngine(RuleEngine.Configuration(rules: [parent, own], groups: [group]))
        let fromEditor = ConnectionRequest(app: helper, host: nil, ip: "203.0.113.1", port: 443)
        #expect(engine.evaluate(fromEditor).matchedRuleID == parent.id)
        #expect(engine.evaluate(fromEditor).action == .deny)
        var other = helper
        other.responsible = nil
        #expect(engine.evaluate(ConnectionRequest(app: other, host: nil, ip: "203.0.113.1", port: 443)).matchedRuleID == own.id)
        var allowParent = parent
        allowParent.action = .allow
        let deny = Rule(action: .deny, condition: RuleCondition(app: .app(webKit)), groupID: group.id)
        let strict = RuleEngine(RuleEngine.Configuration(rules: [allowParent, deny], groups: [group]))
        #expect(strict.evaluate(fromEditor).action == .deny)
    }
}
