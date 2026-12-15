import Foundation
import Testing
@testable import ENGFCore

@Suite("Contain an agent") struct AgentContainmentTests {
    typealias F = Fx
    private static let agent = F.node.ref()
    private static let starter = ResponsibleApp(name: "node", bundleID: nil, path: "/opt/homebrew/bin/node", signing: .adHoc)

    private func plan(domains: [String] = [], localNetwork: Bool = false, blocked: Set<String> = []) -> AgentContainment.Plan {
        AgentContainment.plan(agent: Self.agent, providerDomains: KnownAgent.all[0].providerDomains, domains: domains,
                              localNetwork: localNetwork, groupID: F.group.id, createdAt: F.t0) { server in
            if case .domain(let d) = server { return blocked.contains(d) }
            return false
        }
    }

    private func child(host: String?, ip: String? = "203.0.113.24") -> ConnectionRequest {
        var request = F.req(AppIdentity(name: "git", path: "/usr/bin/git", signing: .apple), host: host, ip: ip)
        request.app.responsible = Self.starter
        return request
    }

    @Test func theAgentAndItsChildrenReachOnlyProviderAndTickedServers() {
        let engine = F.engine(plan(domains: ["example.org"]).rules)
        for request in [F.req(F.node, host: "api.anthropic.com"), child(host: "api.anthropic.com"),
                        F.req(F.node, host: "www.example.org"), child(host: "example.org")] {
            #expect(engine.evaluate(request).action == .allow)
        }
        for request in [F.req(F.node, host: "evil.example"), child(host: "evil.example"), child(host: "api.openai.com")] {
            #expect(engine.evaluate(request).action == .deny)
        }
        #expect(engine.evaluate(F.req(F.node, host: nil, ip: "127.0.0.1", port: 8123)).action == .allow)
    }

    @Test func containmentNeverOpensWhatABlocklistOrAUserRuleBlocks() {
        let made = plan(domains: ["example.org"], localNetwork: true).rules
        #expect(made.allSatisfy { !$0.isPriority })
        var nas = Rule(name: "No NAS", action: .deny,
                       condition: RuleCondition(app: .app(Self.agent), server: .host("nas.local"), port: .any, transport: .any, direction: .outgoing),
                       createdAt: F.t0, groupID: F.group.id)
        nas.sortOrder = made.count
        let engine = F.engine(made + [nas], blocklists: [F.blocklist(["ads.example.org"])])
        #expect(engine.evaluate(F.req(F.node, host: "ads.example.org")).action == .deny)
        #expect(engine.evaluate(child(host: "ads.example.org")).action == .deny)
        #expect(engine.evaluate(F.req(F.node, host: "nas.local", ip: "192.168.1.5")).action == .deny)
        #expect(engine.evaluate(F.req(F.node, host: "www.example.org")).action == .allow)
        #expect(engine.evaluate(F.req(F.node, host: "printer.local", ip: "192.168.1.6")).action == .allow)
    }

    @Test func anUnrelatedProgramIsNotTouched() {
        let engine = F.engine(plan().rules)
        #expect(engine.evaluate(F.req(F.slack, host: "evil.example")).matchedRuleID == nil)
        #expect(engine.evaluate(F.req(F.slack, host: "api.anthropic.com")).matchedRuleID == nil)
    }

    @Test func localNetworkIsOpenOnlyWhenTicked() {
        let lan = F.req(F.node, host: nil, ip: "192.168.1.20")
        #expect(F.engine(plan().rules).evaluate(lan).action == .deny)
        let ticked = F.engine(plan(localNetwork: true).rules)
        #expect(ticked.evaluate(lan).action == .allow)
        #expect(ticked.evaluate(child(host: nil, ip: "192.168.1.20")).action == .allow)
        #expect(ticked.evaluate(F.req(F.node, host: "evil.example")).action == .deny)
    }

    @Test func aServerYourRulesAlreadyDenyIsNeverAllowed() {
        let mine = F.rule(.deny, server: .domain("example.org"))
        let made = plan(domains: ["example.org"], blocked: ["example.org"])
        #expect(made.keptBlocked == ["example.org and its subdomains"])
        let engine = F.engine([mine] + made.rules)
        #expect(engine.evaluate(F.req(F.node, host: "www.example.org")).action == .deny)
        #expect(engine.evaluate(F.req(F.slack, host: "www.example.org")).action == .deny)
    }

    @Test func rulesAreOnlyAllowsForTheTreeAndDeniesForTheTree() {
        let rules = plan(domains: ["example.org"], localNetwork: true).rules
        for rule in rules {
            let targetsAgent = rule.condition.via == Self.agent || rule.condition.app == .app(Self.agent)
            #expect(targetsAgent, "\(rule.name ?? "")")
            #expect(rule.groupID == F.group.id && rule.condition.direction == .outgoing)
        }
        #expect(rules.filter { $0.action == .deny }.count == 2)
    }

    @Test func sentencesNameWhatIsAllowedAndDenied() {
        let sentences = plan(domains: ["example.org"], localNetwork: true).sentences
        #expect(sentences.contains("node and every program it starts may connect to example.org and its subdomains."))
        #expect(sentences.contains("node and every program it starts may connect to the local network."))
        #expect(sentences.last == "Everything else from node and every program it starts is denied.")
    }

    @Test func agentsAreRecognisedByNameOrFolder() {
        #expect(KnownAgent.match(name: "claude", path: nil)?.name == "Claude Code")
        #expect(KnownAgent.match(name: "2.1.341", path: "/Users/me/.local/share/claude/versions/2.1.341")?.name == "Claude Code")
        #expect(KnownAgent.match(name: "Cursor", path: "/Applications/Cursor.app")?.name == "Cursor")
        #expect(KnownAgent.match(name: "gemini", path: nil)?.providerIDs == ["google_ai"])
        #expect(KnownAgent.match(name: "Slack", path: "/Applications/Slack.app") == nil)
        for agent in KnownAgent.all { #expect(agent.providerIDs.allSatisfy { AIWatch.byKey[$0] != nil }) }
    }
}
