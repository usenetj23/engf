import Foundation
import Testing
@testable import ENGFCore

@Suite("Rules for programs started by an application") struct StartedByRuleTests {
    typealias F = Fx

    private static let terminal = ResponsibleApp(name: "Terminal", bundleID: "com.apple.Terminal",
                                                 path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", signing: .apple)
    private static var ref: AppRef { terminal.identity.ref() }

    private func request(startedBy: ResponsibleApp?) -> ConnectionRequest {
        var request = F.req()
        request.app.responsible = startedBy
        return request
    }

    private func rule(_ action: RuleAction, via: AppRef?) -> Rule {
        var rule = F.rule(action)
        rule.condition.via = via
        return rule
    }

    @Test(arguments: [RuleAction.allow, .deny, .ask])
    func appliesOnlyWhenThatApplicationStartedIt(action: RuleAction) {
        let engine = RuleEngine(.init(rules: [rule(action, via: Self.ref)], groups: [F.group]))
        #expect(engine.evaluate(request(startedBy: Self.terminal)).matchedRuleID != nil)
        #expect(engine.evaluate(request(startedBy: nil)).matchedRuleID == nil)
        var other = Self.terminal
        other.bundleID = "com.example.other"
        #expect(engine.evaluate(request(startedBy: other)).matchedRuleID == nil)
    }

    @Test func anImpostorWithoutAVerifiedSignatureIsNotAllowed() {
        var impostor = Self.terminal
        impostor.signing = CodeSigning(kind: .adHoc)
        let engine = RuleEngine(.init(rules: [rule(.allow, via: Self.ref)], groups: [F.group]))
        #expect(engine.evaluate(request(startedBy: impostor)).matchedRuleID == nil)
    }

    @Test func isMoreSpecificThanTheSameRuleWithoutIt() {
        let plain = rule(.deny, via: nil), narrow = rule(.allow, via: Self.ref)
        let engine = RuleEngine(.init(rules: [plain, narrow], groups: [F.group]))
        #expect(engine.evaluate(request(startedBy: Self.terminal)).matchedRuleID == narrow.id)
        #expect(engine.evaluate(request(startedBy: nil)).matchedRuleID == plain.id)
    }

    @Test func theFilterLooksItUpOnlyWhenARuleNeedsIt() {
        #expect(!RuleEngine(.init(rules: [rule(.allow, via: nil)], groups: [F.group])).needsResponsibleApp)
        #expect(RuleEngine(.init(rules: [rule(.allow, via: Self.ref)], groups: [F.group])).needsResponsibleApp)
    }

    @Test func aRuleForEveryStarterCoversOneForASingleStarterButNotTheOtherWay() {
        let broad = rule(.allow, via: nil), narrow = rule(.allow, via: Self.ref)
        #expect(RuleAnalyzer.unreachable(rules: [broad, narrow], groups: [F.group], order: [broad.id, narrow.id], now: F.t0) == [narrow.id: broad.id])
        #expect(RuleAnalyzer.unreachable(rules: [broad, narrow], groups: [F.group], order: [narrow.id, broad.id], now: F.t0).isEmpty)
    }

    private func tool(below ancestors: [ResponsibleApp]?) -> ConnectionRequest {
        var request = F.req()
        request.app.ancestors = ancestors
        return request
    }

    @Test(arguments: [RuleAction.allow, .deny, .ask])
    func throughOtherProgramsItReachesWhatTheyStart(action: RuleAction) {
        let shell = ResponsibleApp(name: "zsh", bundleID: nil, path: "/bin/zsh", signing: .apple)
        var deep = rule(action, via: Self.ref)
        let direct = RuleEngine(.init(rules: [deep], groups: [F.group]))
        deep.condition.viaAnyDepth = true
        let any = RuleEngine(.init(rules: [deep], groups: [F.group]))
        let below = tool(below: [shell, Self.terminal])
        #expect(any.evaluate(below).matchedRuleID == deep.id && direct.evaluate(below).matchedRuleID == nil)
        #expect(any.evaluate(tool(below: nil)).matchedRuleID == nil && any.evaluate(tool(below: [shell])).matchedRuleID == nil)
        #expect(any.evaluate(request(startedBy: Self.terminal)).matchedRuleID == deep.id)
        #expect(any.needsAncestors && !direct.needsAncestors)
    }

    @Test func anAncestorWhoseSignatureIsNotVerifiedIsNotAllowed() {
        var deep = rule(.allow, via: Self.ref), impostor = Self.terminal
        deep.condition.viaAnyDepth = true
        impostor.signing = CodeSigning(kind: .adHoc)
        #expect(RuleEngine(.init(rules: [deep], groups: [F.group])).evaluate(tool(below: [impostor])).matchedRuleID == nil)
    }

    @Test func survivesSaving() throws {
        let saved = rule(.allow, via: Self.ref)
        #expect(try JSONDecoder().decode(Rule.self, from: JSONEncoder().encode(saved)).condition.via == Self.ref)
        var app = F.req().app
        app.responsible = Self.terminal
        #expect(try JSONDecoder().decode(AppIdentity.self, from: JSONEncoder().encode(app)) == app)
    }
}
