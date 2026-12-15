import Foundation
import Testing
@testable import ENGFCore

@Suite("Simulator processes") struct SimulatorProcessTests {
    private static let runtimeMaps = "/Library/Developer/CoreSimulator/Volumes/iOS_22C150/Library/Developer/CoreSimulator/Profiles/Runtimes/iOS 18.2.simruntime/Contents/Resources/RuntimeRoot/Applications/Maps.app/Maps"
    private static let userApp = "/Users/me/Library/Developer/CoreSimulator/Devices/6E2B/data/Containers/Bundle/Application/9A1C/Demo.app/Demo"

    private func mac(_ id: String = "com.apple.Maps", path: String = "/System/Applications/Maps.app/Contents/MacOS/Maps") -> AppIdentity {
        AppIdentity(name: "Maps", bundleID: id, path: path, signing: .apple)
    }

    @Test func theCoreSimulatorFoldersMarkAProcessAsASimulatorOne() {
        #expect(mac(path: Self.runtimeMaps).isSimulator)
        #expect(mac("com.me.Demo", path: Self.userApp).isSimulator)
        #expect(!mac().isSimulator)
        #expect(!AppRef(name: "Maps", path: "/System/Applications/Maps.app/Contents/MacOS/Maps").isSimulator)
        #expect(AppRef(name: "Demo", path: Self.userApp).isSimulator)
    }

    @Test func aRuleForTheMacAppDoesNotCoverTheSimulatorOneWithTheSameBundleID() {
        let macRule = mac().ref()
        #expect(macRule.matches(mac()))
        #expect(!macRule.matches(mac(path: Self.runtimeMaps)))
    }

    @Test func aRuleMadeFromASimulatorProcessCoversOnlySimulatorProcesses() {
        let simulated = mac(path: Self.runtimeMaps)
        let rule = simulated.ref()
        #expect(rule.matches(simulated))
        #expect(rule.matches(mac(path: Self.runtimeMaps.replacingOccurrences(of: "iOS_22C150", with: "iOS_23A100"))))
        #expect(!rule.matches(mac()))
    }

    @Test func aRuleWithoutAPathIsAboutTheMac() {
        let rule = AppRef(name: "Maps", bundleID: "com.apple.Maps", identifyBy: .signature)
        #expect(rule.matches(mac()))
        #expect(!rule.matches(mac(path: Self.runtimeMaps)))
    }

    @Test func aFolderNamedCoreSimulatorElsewhereIsNotTheSimulator() {
        #expect(!mac(path: "/Users/me/Downloads/CoreSimulator/Maps").isSimulator)
        #expect(!mac(path: "/tmp/Library/Developer/CoreSimulator/Maps").isSimulator)
        #expect(!mac(path: "/Applications/CoreSimulator/Maps").isSimulator)
        #expect(mac(path: "/Library/Developer/CoreSimulator/Devices/6E2B/data/Maps").isSimulator)
        #expect(mac(path: "/Users/me/Library/Developer/CoreSimulator/Devices/6E2B/data/Maps").isSimulator)
    }

    @Test func aDenyOrAskRuleBySignatureHoldsBackBothWorldsButAllowDoesNot() {
        let copied = AppIdentity(name: "Evil", bundleID: "com.dev.App", path: "/Users/me/Library/Developer/CoreSimulator/Devices/x/App",
                                 signing: .apple)
        let rule = Rule(action: .deny, condition: RuleCondition(app: .app(copied.ref())), groupID: Fx.group.id)
        let macApp = AppIdentity(name: "App", bundleID: "com.dev.App", path: "/Applications/App.app/Contents/MacOS/App", signing: .apple)
        for action in [RuleAction.deny, .ask] {
            var held = rule; held.action = action
            let engine = RuleEngine(rules: [held], groups: [Fx.group], mode: .silentAllow)
            #expect(engine.matches(held.condition, ConnectionRequest(app: macApp, host: "example.com", ip: "203.0.113.5", port: 443), action: action))
        }
        let macDeny = Rule(action: .deny, condition: RuleCondition(app: .app(macApp.ref())), groupID: Fx.group.id)
        let engine = RuleEngine(rules: [macDeny], groups: [Fx.group], mode: .silentAllow)
        #expect(engine.evaluate(ConnectionRequest(app: copied, host: "example.com", ip: "203.0.113.5", port: 443)).action == .deny)
    }

    @Test func aDenyRuleForAnApplicationHoldsBackASimulatorToolToo() {
        var tool = mac("com.apple.Maps.tool", path: Self.runtimeMaps)
        tool.containerBundleID = "com.apple.Maps"
        #expect(mac().ref().contains(toolIn: tool))
        var macTool = mac("com.apple.Maps.tool", path: "/System/Applications/Maps.app/Contents/Helpers/tool")
        macTool.containerBundleID = "com.apple.Maps"
        #expect(mac().ref().contains(toolIn: macTool))
    }

    @Test func theEngineKeepsThemApart() {
        let allow = Rule(action: .allow, condition: RuleCondition(app: .app(mac().ref())), groupID: Fx.group.id)
        let engine = RuleEngine(rules: [allow], groups: [Fx.group], mode: .silentDeny)
        func verdict(_ app: AppIdentity) -> RuleAction {
            engine.evaluate(ConnectionRequest(app: app, host: "example.com", ip: "203.0.113.5", port: 443)).action
        }
        #expect(verdict(mac()) == .allow)
        #expect(verdict(mac(path: Self.runtimeMaps)) == .deny)
    }

    @Test func aSimulatorProcessIsARowOfItsOwn() {
        #expect(mac().id == "com.apple.Maps")
        #expect(mac(path: Self.runtimeMaps).id == "simulator:com.apple.Maps")
    }

    @Test func theSummaryNamesIt() {
        #expect(mac(path: Self.runtimeMaps).signingSummary.hasPrefix("Simulator process"))
        #expect(mac().signingSummary == CodeSigning.apple.summary)
    }
}
