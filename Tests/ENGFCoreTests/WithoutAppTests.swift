import Foundation
import Testing
@testable import ENGFCore

@Suite("Questions with no app to ask them") struct WithoutAppTests {
    private let program = AppIdentity(name: "Notes", path: "/usr/local/bin/notes", signing: CodeSigning(kind: .adHoc))
    private let server = Endpoint(host: "example.org", ip: "203.0.113.7", port: 443, transport: .tcp)
    private let group = RuleGroup(name: "G", color: .gray, sortOrder: 0)

    private func engine(_ rules: [Rule] = [], denies: Bool, mode: OperatingMode = .alert) -> RuleEngine {
        var configuration = RuleEngine.Configuration(rules: rules, groups: [group], mode: mode)
        configuration.deniesWithoutApp = denies
        return RuleEngine(configuration)
    }

    private func decide(_ engine: RuleEngine, _ app: AppIdentity, _ endpoint: Endpoint, _ direction: TrafficDirection = .outgoing, held: Bool = false) -> Verdict {
        let verdict = engine.evaluate(ConnectionRequest(app: app, endpoint: endpoint, direction: direction, interface: .wifi))
        return engine.withoutApp(verdict, app: app, endpoint: endpoint, direction: direction, wasHeld: held)
    }

    @Test func aQuestionIsAllowedOrDeniedAsChosen() {
        #expect(decide(engine(denies: false), program, server).action == .allow)
        for held in [false, true] {
            let denied = decide(engine(denies: true), program, server, held: held)
            #expect(denied.action == .deny && denied.reason == "eNGF was closed: connections it would ask about are blocked")
            #expect(ExplanationSource(denied) == .appClosed && ExplanationSource(reason: denied.reason, ruleID: nil, action: .deny) == .appClosed)
        }
        #expect(decide(engine(denies: false), program, server, held: true).reason == "Allowed because eNGF quit before the question was answered")
    }

    @Test func rulesAndTheOtherModesDecideAsBefore() {
        let allow = Rule(action: .allow, condition: RuleCondition(app: .app(program.ref())), groupID: group.id)
        let deny = Rule(action: .deny, condition: RuleCondition(app: .app(program.ref())), groupID: group.id)
        #expect(decide(engine([allow], denies: true), program, server).matchedRuleID == allow.id)
        #expect(decide(engine([deny], denies: true), program, server).matchedRuleID == deny.id)
        #expect(decide(engine(denies: true, mode: .silentAllow), program, server).action == .allow)
        var configuration = RuleEngine.Configuration(mode: .alert, filterEnabled: false)
        configuration.deniesWithoutApp = true
        #expect(decide(RuleEngine(configuration), program, server).action == .allow)
        (configuration.filterEnabled, configuration.monitorOnly) = (true, true)
        #expect(decide(RuleEngine(configuration), program, server).action == .allow)
        (configuration.monitorOnly, configuration.pause) = (false, FilterPause(until: Date().addingTimeInterval(600), bootTime: Date()))
        #expect(decide(RuleEngine(configuration), program, server).action == .allow)
    }

    @Test func anAskRuleIsDeniedWithItsRule() {
        var ask = Rule(action: .ask, condition: RuleCondition(app: .app(program.ref())), groupID: group.id)
        let denied = decide(engine([ask], denies: true), program, server)
        #expect(denied.action == .deny && denied.matchedRuleID == ask.id)
        #expect(decide(engine([ask], denies: false), program, server).action == .allow)
        ask.blocksUnlessAllowed = true
        let blocked = decide(engine([ask], denies: false), program, server)
        #expect(blocked.action == .deny && blocked.reason.hasSuffix("Blocked because eNGF was not running to ask"))
        #expect(ExplanationSource(blocked) == .appClosed)
    }

    @Test func whatBringsTheMacAndENGFBackStaysOpen() {
        let denies = engine(denies: true)
        let resolver = AppIdentity(name: "mDNSResponder", path: "/usr/sbin/mDNSResponder", signing: .apple)
        let dns = Endpoint(host: nil, ip: "192.0.2.53", port: 53, transport: .udp)
        #expect(decide(denies, resolver, dns).action == .allow)
        #expect(decide(denies, program, dns).action == .deny)
        #expect(decide(denies, program, Endpoint(host: nil, ip: "127.0.0.1", port: 8_080, transport: .tcp)).action == .allow)
        var copy = resolver
        copy.signing = CodeSigning(kind: .adHoc)
        #expect(decide(denies, copy, dns).action == .deny)
        let own = AppIdentity(name: "eNGF", bundleID: FilterIPC.appBundleID, path: "/Applications/eNGF.app/Contents/MacOS/eNGF",
                              signing: CodeSigning(kind: .developerID, teamID: "TEAM123456"))
        let asked = denies.evaluate(ConnectionRequest(app: own, endpoint: server, direction: .outgoing, interface: .wifi))
        func answer(_ team: String, _ direction: TrafficDirection = .outgoing) -> RuleAction {
            denies.withoutApp(asked, app: own, endpoint: server, direction: direction, ownTeamID: team).action
        }
        #expect(answer("TEAM123456") == .allow && answer("OTHER12345") == .deny && answer("TEAM123456", .incoming) == .deny)
    }

    @Test func anOlderOrNewerConfigurationKeepsAllowing() throws {
        var configuration = RuleEngine.Configuration()
        configuration.deniesWithoutApp = true
        let data = try JSONEncoder().encode(configuration)
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: data).deniesWithoutApp)
        var object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        object["deniesWithoutApp"] = nil
        #expect(try !JSONDecoder().decode(RuleEngine.Configuration.self, from: JSONSerialization.data(withJSONObject: object)).deniesWithoutApp)
        #expect(configuration.fingerprint != RuleEngine.Configuration().fingerprint)
    }

    @Test func turningItOffLoosensAndAFileWithoutKeysDoesNotChangeIt() throws {
        var on = AppSettings()
        on.blocksWhenClosed = true
        let setting = try #require(ControlSetting.named("block-when-closed"))
        #expect(setting.loosens(from: on, to: AppSettings()) && !setting.loosens(from: AppSettings(), to: on))
        #expect(on.loweredProtection(by: AppSettings()) == ["unknown connections allowed while eNGF is closed"])
        #expect(AppSettings().keepingLocal(from: on).blocksWhenClosed && !on.keepingLocal(from: AppSettings()).blocksWhenClosed)
    }
}
