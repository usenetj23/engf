import Foundation
import Testing
@testable import ENGFCore

@Suite("AI agent profile") struct AgentProfileTests {
    typealias F = Fx
    private static let agent = F.node.ref()
    private static let starter = ResponsibleApp(name: "node", bundleID: nil, path: "/opt/homebrew/bin/node", signing: .adHoc)
    private static let groupID = F.group.id

    private func engine(services: [String] = ["anthropic-api", "github"], extra: [String] = []) -> RuleEngine {
        let chosen = services.compactMap(AgentServiceCatalog.service)
        let servers = AgentProfile.servers(services: chosen, extraHosts: extra)
        let rules = AgentProfile.rules(agents: [Self.agent], servers: servers, groupID: Self.groupID, createdAt: F.t0)
        return F.engine(rules)
    }

    private func child(host: String) -> ConnectionRequest {
        var request = F.req(AppIdentity(name: "git", path: "/usr/bin/git", signing: .apple), host: host)
        request.app.responsible = Self.starter
        return request
    }

    @Test func theProgramReachesOnlyTheTickedServices() {
        let engine = engine()
        #expect(engine.evaluate(F.req(F.node, host: "api.anthropic.com")).action == .allow)
        #expect(engine.evaluate(F.req(F.node, host: "codeload.github.com")).action == .allow)
        #expect(engine.evaluate(F.req(F.node, host: "evil.example")).action == .deny)
        #expect(engine.evaluate(F.req(F.node, host: "api.openai.com")).action == .deny)
    }

    @Test func whatTheProgramStartsIsLimitedTheSameWay() {
        let engine = engine()
        #expect(engine.evaluate(child(host: "github.com")).action == .allow)
        #expect(engine.evaluate(child(host: "evil.example")).action == .deny)
        #expect(engine.evaluate(F.req(F.slack, host: "evil.example")).matchedRuleID == nil)
    }

    @Test func loopbackStaysOpenForLocalTools() {
        let engine = engine()
        #expect(engine.evaluate(F.req(F.node, host: nil, ip: "127.0.0.1", port: 8123)).action == .allow)
    }

    @Test func hoodBetweenTheAgentAndItsToolKeepsWorking() {
        let engine = engine(services: ["anthropic-api", "npm"])
        let shell = ResponsibleApp(name: "zsh", bundleID: nil, path: "/bin/zsh", signing: .apple)
        let hood = AppIdentity(name: "hood", path: "/Users/x/.local/bin/hood", signing: .adHoc)
        var hoodLeg = F.req(hood, host: "registry.npmjs.org")
        hoodLeg.app.ancestors = [shell, Self.starter]
        #expect(engine.evaluate(hoodLeg).action == .allow)
        var elsewhere = F.req(hood, host: "evil.example")
        elsewhere.app.ancestors = hoodLeg.app.ancestors
        #expect(engine.evaluate(elsewhere).action == .deny)
        var toolLeg = F.req(AppIdentity(name: "node", path: "/usr/local/bin/node", signing: .adHoc), host: nil, ip: "127.0.0.1", port: 49_152)
        toolLeg.app.ancestors = [ResponsibleApp(name: "hood", bundleID: nil, path: hood.path, signing: .adHoc), shell, Self.starter]
        #expect(engine.evaluate(toolLeg).action == .allow)
    }

    @Test func thePackageManagersTemplateKeepsThemToTheirRegistries() {
        let template = ProfileTemplate.packageManagers
        let chosen = AgentServiceCatalog.all.filter { template.defaultServices.contains($0.id) }
        #expect(Set(chosen.map(\.id)) == ["npm", "pypi", "crates", "homebrew", "go"])
        let rules = AgentProfile.rules(agents: [Self.agent], servers: AgentProfile.servers(services: chosen), groupID: Self.groupID,
                                       createdAt: F.t0, notes: template.notes)
        let engine = F.engine(rules)
        #expect(engine.evaluate(F.req(F.node, host: "registry.npmjs.org")).action == .allow)
        #expect(engine.evaluate(F.req(F.node, host: "proxy.golang.org")).action == .allow)
        #expect(engine.evaluate(F.req(F.node, host: "api.anthropic.com")).action == .deny)
        #expect(engine.evaluate(child(host: "collector.example")).action == .deny)
        #expect(engine.evaluate(child(host: "files.pythonhosted.org")).action == .allow)
        #expect(rules.allSatisfy { $0.notes == "Package managers profile" })
    }

    @Test func theDenyIsLessSpecificThanEveryAllow() {
        let servers = AgentProfile.servers(services: AgentServiceCatalog.all)
        let rules = AgentProfile.rules(agents: [Self.agent], servers: servers, groupID: Self.groupID, createdAt: F.t0)
        let deny = rules.filter { $0.action == .deny }, allow = rules.filter { $0.action == .allow }
        #expect(deny.count == 2 && !allow.isEmpty)
        for d in deny { for a in allow { #expect(d.condition.specificity < a.condition.specificity) } }
        #expect(rules.allSatisfy { !$0.isPriority })
    }

    @Test func theProfileNeverOpensWhatABlocklistOrAMoreSpecificRuleBlocks() {
        let servers: [ServerMatcher] = [.domain("example.org"), .network(.localNetwork)]
        var nas = F.rule(.deny, server: .host("nas.local"))
        nas.condition.app = .app(Self.agent)
        let agent = AgentProfile.rules(agents: [Self.agent], servers: servers, groupID: Self.groupID, createdAt: F.t0)
        let engine = F.engine(agent + [nas], blocklists: [F.blocklist(["ads.example.org"])])
        #expect(engine.evaluate(F.req(F.node, host: "ads.example.org")).action == .deny)
        #expect(engine.evaluate(F.req(F.node, host: "nas.local", ip: "192.168.1.5")).action == .deny)
        #expect(engine.evaluate(F.req(F.node, host: "www.example.org")).action == .allow)
    }

    @Test func aBroaderAllowForEveryProgramStillReachesTheAgent() {
        let broad = F.rule(.allow, server: .domain("example.org"))
        let agent = AgentProfile.rules(agents: [Self.agent], servers: [], groupID: Self.groupID, createdAt: F.t0)
        let engine = F.engine([broad] + agent)
        #expect(engine.evaluate(F.req(F.node, host: "www.example.org")).action == .allow)
        #expect(engine.evaluate(F.req(F.node, host: "evil.example")).action == .deny)
    }

    @Test func invalidTypedHostsAreLeftOutAndDuplicatesCollapse() {
        let servers = AgentProfile.servers(services: [AgentServiceCatalog.service("npm")!], extraHosts: ["registry.npmjs.org", "bad host!", "Example.com."],
                                           domains: ["example.com", "pypi.org"])
        #expect(servers == [.host("registry.npmjs.org"), .host("registry.yarnpkg.com"), .host("example.com"), .domain("pypi.org")])
    }

    @Test func theCatalogHasUniqueIDsAndValidHosts() {
        let ids = AgentServiceCatalog.all.map(\.id)
        #expect(Set(ids).count == ids.count)
        for host in AgentServiceCatalog.all.flatMap(\.hosts) { #expect(DomainName.isValid(host) && host == host.lowercased()) }
    }

    private func entry(_ host: String, path: String = "/opt/homebrew/bin/node", startedBy: String = "", action: RuleAction = .allow,
                       direction: TrafficDirection = .outgoing, at: Date = F.t0) -> LogEntry {
        LogEntry(at: at, appID: "x", appName: "x", action: action, host: host, ip: "203.0.113.1", port: 443, transport: .tcp,
                 direction: direction, interface: "en0", country: "", reason: "", path: path, startedBy: startedBy)
    }

    @Test func observedHostsAreGroupedByRegistrableDomain() {
        let entries = [entry("api.anthropic.com"), entry("statsig.anthropic.com"), entry("api.anthropic.com", action: .deny),
                       entry("github.com", at: F.t0.addingTimeInterval(60)),
                       entry("pypi.org", path: "/usr/bin/git", startedBy: "/opt/homebrew/bin/node"),
                       entry("other.example", path: "/Applications/Slack.app/Contents/MacOS/Slack"),
                       entry("incoming.example", direction: .incoming), entry(""), entry("203.0.113.9")]
        let seen = AgentProfile.observed(entries, agents: [Self.agent])
        #expect(seen.map(\.domain) == ["anthropic.com", "github.com", "pypi.org"])
        #expect(seen[0].connections == 3 && seen[0].hosts == ["api.anthropic.com", "statsig.anthropic.com"] && seen[0].wasAllowed)
        #expect(seen[1].lastSeen == F.t0.addingTimeInterval(60))
    }
}
