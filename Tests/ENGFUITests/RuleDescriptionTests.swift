import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct RuleDescriptionTests {
    private let apps = [
        AppCandidate(name: "Slack", bundleID: "com.example.slack", path: "/Applications/Slack.app/Contents/MacOS/Slack", source: .installed),
        AppCandidate(name: "Google Chrome", bundleID: "com.example.chrome", path: "/a", source: .installed),
        AppCandidate(name: "Google Drive", bundleID: "com.example.drive", path: "/b", source: .installed),
        AppCandidate(name: "tool", bundleID: nil, path: "/usr/local/bin/tool", source: .installed),
    ]

    private func rules(_ reply: String) throws -> String {
        try RuleDescription.rules(in: reply) { try RuleDescription.application(called: $0, among: apps) }
    }

    @Test func theReplyIsFoundBehindReasoningAndFences() throws {
        let text = try rules("<think>maybe {\"action\":\"allow\"}</think>\nHere:\n```json\n[{\"action\":\"deny\",\"app\":\"slack\",\"name\":\"a ] b\"}]\n```")
        let made = try #require(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: String]])
        #expect(made == [["action": "deny", "app": "com.example.slack", "name": "a ] b"]])
    }

    @Test func anApplicationIsNeverGuessed() {
        let find = { try? RuleDescription.application(called: $0, among: self.apps) }
        #expect(find("Chrome") == "com.example.chrome" && find("tool") == "/usr/local/bin/tool" && find("com.example.Slack") == "com.example.slack")
        #expect(find("Google") == nil && find("Sla") == nil && find("") == nil)
    }

    @Test(arguments: [
        #"{"unclear":"Which app?"}"#, "Sorry, no.", "[]", #"[{"action":"allow"}]"#, #"[{"action":"allow","port":443,"days":"mon"}]"#,
        #"[{"action":"deny","app":"Unknown"}]"#, #"[{"action":"deny","app":5}]"#, #"[{"action":"deny","priority":"high"}]"#, "[1]", "{\"action\":",
        #"[{"action":"deny","port":1},{"action":"deny","port":2},{"action":"#, #"[{"action" "deny"}]"#, "{\"action\":\"deny\"}\n{\"action\":\"deny\",\"port\":1}",
    ])
    func anythingUnclearIsRefused(reply: String) {
        #expect(throws: RulePaste.Failure.self) { _ = try rules(reply) }
    }

    @Test func aHostileReplyIsReadInOnePass() {
        #expect(ModelReply.json(in: String(repeating: "[", count: 100_000)) == nil)
        #expect(ModelReply.json(in: String(repeating: "[", count: 100_001)) == nil)
        #expect(ControlValues.weekdays("mon-fri") == nil && ControlValues.weekdays("Monday,sun") == [1, 2])
    }

    @Test func aCutOffReplyIsNoticed() {
        #expect(AIProvider.custom.reply(Data(#"{"choices":[{"finish_reason":"length"}]}"#.utf8)).isCutOff)
        #expect(AIProvider.anthropic.reply(Data(#"{"stop_reason":"max_tokens"}"#.utf8)).isCutOff)
        let reasoning = Data(#"{"choices":[{"finish_reason":"stop","message":{"content":"","reasoning_content":"draft"}}]}"#.utf8)
        #expect(!AIProvider.custom.reply(reasoning).isCutOff && AIProvider.custom.reply(reasoning).text.isEmpty)
    }

    @Test func onlyNamesInTheDescriptionAreSent() {
        let facts = RuleDescription.facts("Block browsers at night", names: [("appGroup", "Browsers"), ("schedule", "Secret project")])
        #expect(facts.contains("appGroup: Browsers") && !facts.contains("Secret"))
    }

    @Test func daysAndHoursReuseOrMakeASchedule() throws {
        let m = AppModel.preview
        let group = RuleGroup(name: "Mine")
        m.groups = [group]
        m.put(schedules: [])
        var made: [Schedule] = []
        var context = m.shortRuleContext(application: { _ in nil })
        #expect(throws: (any Error).self) { _ = try context.rule(from: ["action": "deny", "hours": "18:00-00:00"]) }
        context.newSchedule = { days, hours in
            made.append(Schedule(name: "New", weekdays: days, windows: hours))
            return made[made.count - 1]
        }
        let rule = try context.rule(from: ["action": "deny", "days": "mon,tue", "hours": "18:00-00:00"])
        #expect(rule.scheduleID == made.first?.id && made.first?.weekdays == [2, 3] && made.first?.windows == [.init(start: 1080, end: 0)])
        #expect(throws: (any Error).self) { _ = try context.rule(from: ["action": "deny", "days": "someday"]) }
        #expect(throws: (any Error).self) { _ = try context.rule(from: ["action": "deny", "hours": "18"]) }

        let unused = Schedule(name: "Unused", weekdays: [1], windows: [])
        #expect(m.pasteRules([rule], anchor: nil, schedules: made + [unused]).count == 1)
        #expect(m.schedules.map(\.id) == made.map(\.id))
        #expect(m.pasteRules([rule], anchor: nil, schedules: made).isEmpty && m.schedules.count == 1)
        m.shortRuleContext(application: { _ in nil }).schedules.forEach { #expect($0.id == made.first?.id) }
    }
}

@MainActor struct TrafficQuestionTests {
    @Test func theLookupBecomesASearch() throws {
        let lookup = try TrafficLookup(reply: #"{"show":"servers","range":"d7","app":"Slack","server":"example.com","country":"pl","blocked":true,"order":"sent"}"#)
        #expect(lookup.search == #"host:"example.com" country:"PL" verdict:deny"#)
        #expect(lookup.range == .d7 && lookup.order == .connections)
        #expect(lookup.app == "Slack" && lookup.title(app: "Slack", filter: "Mail") == "Servers by connections, Slack, example.com, Poland, blocked, last 7 days, filtered: Mail")
    }

    @Test(arguments: [
        #"{"show":"passwords"}"#, #"{}"#, "no", #"{"unclear":"When?"}"#, #"{"show":"total","range":"y5"}"#, #"{"show":"total","app":"a\" OR \"b"}"#,
        #"{"show":"total","country":"Poland"}"#, #"{"show":"total","day":"monday"}"#, #"{"show":"total","blocked":"yes"}"#, #"{"show":"total","server":"google"}"#,
    ])
    func whatIsNotUnderstoodIsRefused(reply: String) {
        #expect(throws: RulePaste.Failure.self) { _ = try TrafficLookup(reply: reply) }
    }

    @Test func anAddressIsLookedForAsAnAddress() throws {
        #expect(try TrafficLookup(reply: #"{"show":"total","server":"1.1.1.1"}"#).search == #"ip:"1.1.1.1""#)
        #expect(try TrafficLookup(reply: #"{"show":"total","server":"2606:4700::1111"}"#).search == #"ip:"2606:4700::1111""#)
        #expect(ConnectionQuery.parse(#"ip:"2606:4700::1111""#).key == ConnectionQuery.parse("ip:2606:4700::1111").key)
    }

    @Test func eNGFCountsTheAnswer() throws {
        let m = AppModel.preview
        func connection(_ id: String, _ app: String, _ host: String, sent: UInt64, denied: Bool = false) -> Connection {
            var made = Connection(id: id, app: AppIdentity(name: app, bundleID: "com.example.\(app)", path: "/Applications/\(app).app/Contents/MacOS/\(app)", signing: .developer("Example", team: "TEAM")),
                                  endpoint: Endpoint(host: host, ip: "192.0.2.\(id)", port: 443, transport: .tcp),
                                  state: .established, bytesSent: sent, bytesReceived: 0, verdict: Verdict(action: .allow, source: .oneTimeDecision, reason: ""))
            (made.firstSeen, made.lastSeen) = (Date(), Date())
            if denied { made.verdict = Verdict(action: .deny, source: .oneTimeDecision, reason: "") }
            return made
        }
        m.connections = [connection("1", "Slack", "a.example.com", sent: 10), connection("2", "Slack", "b.example.com", sent: 5),
                         connection("3", "Mail", "example.org", sent: 100), connection("4", "Mail", "example.net", sent: 0, denied: true)]
        let apps = try m.answer(TrafficLookup(reply: #"{"show":"applications","order":"sent"}"#))
        #expect(apps.rows.map(\.name) == ["Mail", "Slack"] && apps.rows.map(\.sent) == [100, 15])
        let servers = try m.answer(TrafficLookup(reply: #"{"show":"servers","server":"example.com","order":"sent"}"#))
        #expect(servers.rows.map(\.name) == ["a.example.com", "b.example.com"])
        let blocked = try m.answer(TrafficLookup(reply: #"{"show":"servers","blocked":true}"#))
        #expect(blocked.rows.map(\.name) == ["example.net"])
        #expect(throws: RulePaste.Failure.self) { _ = try m.answer(TrafficLookup(reply: #"{"show":"total","app":"Nothing"}"#)) }
        m.connections = ConnectionList(Array(m.connections) + [connection("5", "Mailspring", "example.org", sent: 7)])
        m.monitorFilter.decision = .denied
        let mail = try m.answer(TrafficLookup(reply: #"{"show":"total","app":"mail"}"#))
        #expect(mail.rows.map(\.sent) == [100] && mail.rows.first?.connections == 2, "neither Mailspring nor the monitor's filter counts")
        m.showInMonitor(mail)
        #expect(m.monitorFocusApp != nil && m.searchText.isEmpty && !m.monitorFilter.isActive)
        m.showInMonitor(servers)
        #expect(m.monitorFocusApp == nil)
        #expect(m.route == .networkMonitor && m.searchText == #"host:"example.com""# && m.monitorRange == .h24)
    }
}

@MainActor @Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["ENGF_AI_MODEL"] != nil)) struct LocalModelTests {
    private func reply(_ facts: String, _ instructions: String) async throws -> String {
        let m = AppModel.preview
        m.settings.aiExplanationsEnabled = true
        m.settings.aiProvider = .custom
        m.settings.aiEndpointURL = "http://127.0.0.1:8000/v1"
        m.settings.reviewsAIRequests = false
        m.setAIModelName(ProcessInfo.processInfo.environment["ENGF_AI_MODEL"] ?? "")
        return try await m.askModel(facts, instructions: instructions)
    }

    @Test(arguments: ["Block Slack after 18:00 on weekdays", "Zablokuj Slacka po 18:00 w dni robocze", "Allow Mail to reach example.com on port 993 only for one hour",
                      "Zablokuj wszystkim programom Rosję i Chiny", "Make it safer"])
    func rules(description: String) async throws {
        let answer = try await reply(description, RuleDescription.instructions(now: Date()))
        let m = AppModel.preview
        var context = m.shortRuleContext { AppRef(name: $0, bundleID: $0, path: "/a") }
        context.newSchedule = { Schedule(name: "New", weekdays: $0, windows: $1) }
        let made = Result {
            let text = try RuleDescription.rules(in: answer) { $0 }
            let objects = try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: Any]] ?? []
            return try objects.map { RuleSentence.make(try context.rule(from: $0), appGroups: []) }
        }
        print("RULES", description, "=>", answer.suffix(260).replacingOccurrences(of: "\n", with: " "), "=>", made)
    }

    @Test(arguments: ["Which app sent the most data this week?", "Która aplikacja wysłała najwięcej danych w tym miesiącu?", "Co łączyło się z google.com?",
                      "What was blocked today in Slack?", "What is the weather?"])
    func traffic(question: String) async throws {
        let answer = try await reply(question, TrafficLookup.instructions)
        print("ASK", question, "=>", Result { let lookup = try TrafficLookup(reply: answer); return lookup.title(app: lookup.app, filter: nil) })
    }
}
