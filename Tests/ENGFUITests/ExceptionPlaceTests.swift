import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Exceptions from the command line") struct ExceptionPlaceTests {
    private let curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)

    private let exception = #"{"action":"allow","app":"/usr/bin/curl","host":"t.example","port":443}"#

    private func model() throws -> (AppModel, list: Blocklist) {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        let group = RuleGroup(name: "My Rules")
        m.groups = [group]
        m.isLoaded = true
        m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false; $0.blocklistsFollowAliases = true; $0.revertRiskyChanges = false }
        let list = Blocklist(name: "Trackers", source: .imported(path: "/tmp/a.txt"), entries: [try #require(BlocklistEntry("t.example"))])
        m.blocklists = [list]
        let reasons = ["www.shop.example": "Blocked by blocklist “Trackers” (matches t.example) because www.shop.example is an alias of t.example",
                       "t.example": "Blocked by blocklist “Trackers” (matches t.example)"]
        m.connections = ConnectionList(reasons.map { host, reason in
            Connection(app: curl, endpoint: Endpoint(host: host, ip: "192.0.2.7", port: 443, transport: .tcp),
                       verdict: Verdict(action: .deny, source: .blocklist(id: list.id, entry: "t.example"), reason: reason))
        })
        m.rules = [Rule(name: "Other", action: .allow, condition: RuleCondition(server: .host("other.example")), groupID: group.id),
                   Rule(name: "BLOCK ALL", action: .deny, condition: RuleCondition(direction: .both), groupID: group.id)]
        m.setTopToBottom(true)
        m.moveInOrder([list.id], before: m.evaluationOrder?.first, separator: nil)
        #expect(m.evaluationOrder?.first == list.id)
        return (m, list)
    }

    private func verdict(_ m: AppModel, _ host: String) -> Verdict {
        var request = ConnectionRequest(app: curl, host: host, ip: "192.0.2.7", port: 443, transport: .tcp)
        if host == "www.shop.example" { request.aliases = [host: ["t.example"]] }
        return RuleEngine(m.engineConfiguration).evaluate(request)
    }

    private func add(_ m: AppModel, _ json: String, _ options: [String] = []) async throws -> String {
        var request = try #require(ControlRequest(arguments: ["rules", "add", "--file", "-"] + options))
        request.call?.options["file"] = nil
        request.payload = json
        let response = await m.handleControl(request)
        #expect(response.ok, "\(response.output)")
        return response.output
    }

    @Test(arguments: ["t.example", "www.shop.example"]) func anExceptionGoesAboveTheListThatBlocksIt(host: String) async throws {
        let (m, list) = try model()
        #expect(verdict(m, host).matchedBlocklistID == list.id)
        let output = try await add(m, #"{"action":"allow","app":"/usr/bin/curl","host":"\#(host)","port":443}"#)
        #expect(verdict(m, host).action == .allow && !output.contains("stays below"))
        #expect(m.blocklists == [list], "the list goes on")
    }

    @Test func anExceptionHeldByItsSectionIsSaidToHaveNoEffect() async throws {
        let (m, list) = try model()
        m.addAutomaticSeparator(.temporary)
        let section = try #require(m.ruleSeparators.first { $0.automatic == .temporary })
        m.moveSeparatorBlock(section.id, before: m.rules.last?.id)
        let timed = #"{"action":"allow","app":"/usr/bin/curl","host":"t.example","port":443,"lifetime":"1h"}"#
        let output = try await add(m, timed)
        #expect(output.contains("stays below the blocklist Trackers"))
        #expect(verdict(m, "t.example").matchedBlocklistID == list.id)
        try #require(m.deleteRule(#require(m.rules.last).id))
        let json = try #require(try JSONSerialization.jsonObject(with: Data(try await add(m, timed, ["--json"]).utf8)) as? [String: Any])
        #expect((json["stillBlocked"] as? [[String: String]])?.first?["list"] == "Trackers")
    }

    @Test func anExceptionIsNotMovedAboveADenyRule() async throws {
        let (m, _) = try model()
        let group = try #require(m.groups.first)
        let range = try #require(CIDR("192.0.2.0/24"))
        let deny = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(curl.ref()), server: .cidr(range)), groupID: group.id)))
        m.placeOnTop(deny)
        _ = try await add(m, exception)
        #expect(verdict(m, "t.example").matchedRuleID == deny.id)
    }

    @Test func anExceptionDoesNotPassADenyBelowTheList() async throws {
        let (m, list) = try model()
        let group = try #require(m.groups.first)
        let deny = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(curl.ref()), transport: .udp), groupID: group.id)))
        m.moveInOrder([deny.id], before: m.evaluationOrder?.dropFirst().first, separator: nil)
        let output = try await add(m, exception)
        #expect(output.contains("stays below the blocklist Trackers") && m.evaluationOrder?.first == list.id)
    }

    @Test func anExceptionPassesNoRuleThatMayStopIt() async throws {
        let stopping = [Rule(action: .deny, condition: RuleCondition(geo: .countries(["DE"])), groupID: UUID()),
                        Rule(action: .deny, condition: RuleCondition(server: .host("sub.t.example")), groupID: UUID()),
                        Rule(action: .ask, condition: RuleCondition(app: .app(curl.ref()), transport: .udp), groupID: UUID())]
        for var rule in stopping {
            let (m, list) = try model()
            rule.groupID = try #require(m.groups.first).id
            let added = try #require(m.addRule(rule))
            m.moveInOrder([added.id], before: m.evaluationOrder?.dropFirst().first, separator: nil)
            let output = try await add(m, #"{"action":"allow","app":"/usr/bin/curl","domain":"t.example","port":443}"#)
            #expect(output.contains("between them"), "\(output)")
            #expect(output.contains(added.id.uuidString), "\(output)")
            #expect(m.evaluationOrder?.first == list.id)
        }
    }

    @Test func aRuleThatIsOffHoldsNoExceptionBack() async throws {
        let (m, list) = try model()
        let group = try #require(m.groups.first)
        let off = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(geo: .countries(["CN", "RU"])), isEnabled: false, groupID: group.id)))
        m.moveInOrder([off.id], before: m.evaluationOrder?.dropFirst().first, separator: nil)
        #expect(m.evaluationOrder?.prefix(2) == [list.id, off.id])
        #expect(try await !add(m, exception).contains("stays below"))
        #expect(verdict(m, "t.example").action == .allow)
    }

    @Test func aRuleInASectionThatIsOffHoldsAnExceptionBack() async throws {
        let (m, list) = try model()
        let group = try #require(m.groups.first)
        let deny = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(curl.ref()), transport: .udp), groupID: group.id)))
        let section = m.addSeparator(name: "Work", color: .blue)
        m.moveInOrder([deny.id], before: m.evaluationOrder?.dropFirst().first, separator: section.id)
        m.setSeparator(section.id, active: false)
        #expect(m.section(deny.id) == section.id && m.enforcedRules.contains { $0.id == deny.id && !$0.isEnabled })
        let output = try await add(m, exception)
        #expect(output.contains(deny.id.uuidString) && verdict(m, "t.example").matchedBlocklistID == list.id, "\(output)")
    }

    @Test func aDenyAboveTheListIsNoObstacle() async throws {
        let (m, list) = try model()
        let group = try #require(m.groups.first)
        let deny = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(curl.ref()), transport: .udp), groupID: group.id)))
        m.placeOnTop(deny)
        #expect(try await !add(m, exception).contains("stays below"))
        #expect(m.evaluationOrder?.first == deny.id && m.evaluationOrder?.dropFirst(2).first == list.id)
        #expect(verdict(m, "t.example").action == .allow)
    }

    @Test func anExceptionStaysInTheSectionOfItsGroup() async throws {
        let (m, list) = try model()
        let group = try #require(m.groups.first)
        let section = m.addSeparator(name: "Work", color: .blue)
        m.changeSeparators { if $0.id == section.id { $0.groups = [group.id] } }
        let output = try await add(m, exception)
        let added = try #require(m.rules.last)
        #expect(m.section(added.id) == section.id)
        #expect(output.contains("stays below") && verdict(m, "t.example").matchedBlocklistID == list.id)
    }

    @Test func anExceptionPassesEveryListThatBlocksIt() async throws {
        let (m, list) = try model()
        let second = Blocklist(name: "More", source: .imported(path: "/tmp/b.txt"), entries: list.entries)
        m.blocklists = [list, second]
        m.moveInOrder([second.id], before: list.id, separator: nil)
        #expect(verdict(m, "t.example").matchedBlocklistID == second.id)
        #expect(try await !add(m, exception).contains("stays below"))
        #expect(verdict(m, "t.example").action == .allow)
    }

    @Test func monitoringOnlyDoesNotHideTheList() async throws {
        let (m, list) = try model()
        m.monitorOnly = true
        _ = try await add(m, exception)
        let order = try #require(m.evaluationOrder), added = try #require(m.rules.last)
        #expect(try #require(order.firstIndex(of: list.id)) > #require(order.firstIndex(of: added.id)))
    }

    @Test func anAllowNoListBlocksStaysWhereNewRulesGo() async throws {
        let (m, list) = try model()
        _ = try await add(m, #"{"action":"allow","app":"/usr/bin/curl","host":"free.example","port":443}"#)
        #expect(m.evaluationOrder?.first == list.id)
        #expect(verdict(m, "free.example").action == .allow)
    }
}
