import Foundation
import Testing
@testable import ENGFCore

@Suite("engfctl explain") struct ExplainTests {
    let group = RuleGroup(name: "Mine")
    let app = AppIdentity(name: "Probe", bundleID: "test.probe", path: "/Applications/Probe.app/Contents/MacOS/Probe", signing: CodeSigning(kind: .unsigned))
    let at = Date(timeIntervalSince1970: 2_000_000)

    func rule(_ action: RuleAction, host: String, name: String = "", modified: Date? = nil, priority: Bool = false) -> Rule {
        Rule(name: name, action: action, condition: RuleCondition(app: .any, server: .host(host)), createdAt: Date(timeIntervalSince1970: 1_000),
             modifiedAt: modified, groupID: group.id, isPriority: priority)
    }

    func engine(_ rules: [Rule] = [], lists: [Blocklist] = [], mode: OperatingMode = .silentAllow, lockdown: Bool = false, monitor: Bool = false) -> RuleEngine {
        var c = RuleEngine.Configuration(rules: rules, groups: [group], blocklists: lists, appGroups: [], profile: nil, mode: mode,
                                         filterEnabled: true, allowIncomingFromLocalNetwork: true)
        c.lockdown = lockdown
        c.monitorOnly = monitor
        return RuleEngine(c)
    }

    func entry(_ reason: String, action: RuleAction = .deny, rule: UUID? = nil, host: String = "ads.example", port: UInt16 = 443) -> LogEntry {
        LogEntry(id: 7, at: at, appID: app.id, appName: app.name, action: action, host: host, ip: "203.0.113.9", port: port, transport: .tcp,
                 direction: .outgoing, interface: "en0", country: "NL", reason: reason, ruleID: rule, bundleID: "test.probe", path: app.path)
    }

    func call(_ line: String) -> ControlCall? {
        guard case .success(let call) = ControlCall.parse(line.split(separator: " ").map(String.init)) else { return nil }
        return call
    }

    func request(_ line: String) -> Result<ExplainRequest, ExplainRequest.Problem>? { call(line).map(ExplainRequest.parse) }


    @Test func nameOneConnectionInEachWay() throws {
        #expect(try request("explain --last-denied --json")?.get() == .lastDenied(app: nil))
        #expect(try request("explain --last-denied --app Safari")?.get() == .lastDenied(app: "Safari"))
        #expect(try request("explain --last")?.get() == .last)
        #expect(try request("explain 42 --json")?.get() == .entry(42))
        #expect(try request("explain --host ads.example --app test.probe --port 8443 --proto udp")?.get()
                == .whatIf(host: "ads.example", app: "test.probe", port: 8443, transport: .udp))
        #expect(try request("explain --host=ads.example --app=test.probe")?.get() == .whatIf(host: "ads.example", app: "test.probe", port: nil, transport: nil))
        #expect(call("explain --last-denied --json")?.json == true, "a flag takes no value, so --json after it is still the output switch")
    }

    @Test func refusesWhatDoesNotNameExactlyOneConnection() {
        let bad = ["explain", "explain --last --last-denied", "explain 5 --last", "explain 0", "explain abc", "explain -3", "explain --host x.example",
                   "explain --app Probe", "explain --last --port 80", "explain --last-denied --proto tcp", "explain --last --app Probe",
                   "explain 5 --app Probe", "explain --host x.example --app Probe --port 70000", "explain --host x.example --app Probe --proto gopher",
                   "explain --host x.example --app Probe --host y.example"]
        for line in bad {
            guard let parsed = request(line) else { continue }
            if case .success(let value) = parsed { Issue.record("\(line) was accepted as \(value)") }
        }
        #expect(call("explain --bogus") == nil)
        #expect(call("explain 1 2") == nil, "at most one positional argument")
    }

    @Test func isAHistoryCommandWithAUsageThatShowsItsFlags() throws {
        let spec = try #require(ControlCatalog.spec(exactly: ["explain"]))
        #expect(spec.access == .history)
        #expect(spec.usage.contains("[--last-denied]") && spec.usage.contains("[--last]") && spec.usage.contains("[--host <value>]"))
        #expect(ControlCall(path: ["explain"], options: ["last": ["on"]]).problem() == nil)
        #expect(ControlCall(path: ["explain"], options: ["nonsense": ["on"]]).problem() != nil)
    }

    @Test func anAddressLoggedAsTheHostIsReplayedAsAnAddress() {
        var logged = entry("Blocked by blocklist “Bad” (matches 203.0.113.9)")
        logged.host = "203.0.113.9"
        let replayed = ConnectionExplainer.request(from: logged, app: app)
        #expect(replayed.host == nil && replayed.ip == "203.0.113.9")
        #expect(ConnectionExplainer.request(from: entry(""), app: app).host == "ads.example")
    }


    @Test func theJSONKeysAreStable() throws {
        let deny = rule(.deny, host: "ads.example", name: "No ads")
        let result = ConnectionExplainer.explain(entry: entry("No ads: Deny all → ads.example", rule: deny.id), app: app, engine: engine([deny]), now: at)
        let object = try #require(try JSONSerialization.jsonObject(with: Data(result.render(json: true).utf8)) as? [String: Any])
        #expect(Set(object.keys) == ["decision", "source", "reason", "rule", "list", "app", "bundle_id", "host", "address", "port", "protocol", "direction",
                                     "time", "origin", "log_entry_id", "configuration_changed", "changed_since", "today", "matching_rules",
                                     "suggested_fix", "suggested_commands"])
        #expect(object["decision"] as? String == "deny" && object["source"] as? String == "rule" && object["origin"] as? String == "recorded")
        #expect(object["port"] as? Int == 443 && object["protocol"] as? String == "tcp" && object["log_entry_id"] as? Int == 7)
        let facts = try #require(object["rule"] as? [String: Any])
        #expect(facts["id"] as? String == deny.id.uuidString && facts["name"] as? String == "No ads" && facts["exists"] as? Bool == true)
        #expect(facts["sentence"] as? String == deny.title() && facts["enabled"] as? Bool == true)
        #expect(object["list"] is NSNull && object["changed_since"] is NSNull && object["configuration_changed"] as? Bool == false)
        #expect((object["suggested_fix"] as? [String])?.isEmpty == false)
        #expect(try #require(object["time"] as? String).hasPrefix("1970-01-24"))
    }

    @Test func textOutputPrintsOneSuggestionPerLine() {
        let result = ConnectionExplainer.explain(entry: entry("Lockdown is on: only connections with an Allow rule go through"), app: app, engine: engine(lockdown: true), now: at)
        let lines = result.render(json: false).split(separator: "\n").map(String.init)
        #expect(lines.first == "decision\tdeny" && lines.contains("source\tlockdown"))
        #expect(lines.filter { $0.hasPrefix("suggested_fix\t") }.count == result.suggestedFix.count && result.suggestedFix.count >= 2)
    }


    @Test func eachSourceIsReadBackFromTheLogAndHasAFix() throws {
        let id = UUID()
        let cases: [(String, RuleAction, UUID?, ExplanationSource)] = [
            ("Deny all → ads.example", .deny, id, .rule),
            ("Blocked by blocklist “Trackers” (matches *.ads.example)", .deny, nil, .blocklist),
            ("Lockdown is on: only connections with an Allow rule go through", .deny, nil, .lockdown),
            ("VPN kill switch: this connection would not go through a VPN", .deny, nil, .killSwitch),
            ("Only through VPN: Allow all → ads.example", .deny, id, .vpnRequired),
            ("Exit country: Allow all → ads.example is allowed only in Sweden, the exit country is Norway", .deny, id, .exitCountry),
            ("Call or game mode is on: new connections of Probe are blocked until it ends", .deny, nil, .callMode),
            ("Data limit reached: Probe used its daily data, new connections are blocked until 00:00", .deny, nil, .dataLimit),
            ("No rule matched: Silent Deny blocks it", .deny, nil, .mode),
            ("No rule matched: incoming connections are denied by default", .deny, nil, .incomingDefault),
            ("No rule matched: incoming connections from the local network are allowed", .allow, nil, .localNetworkIncoming),
            (Verdict.unansweredReason(allowed: false), .deny, nil, .alertTimeout),
            ("Dropped by IPS: ET MALWARE x", .deny, nil, .intrusionPrevention),
            ("Protocol does not match the port: TLS on port 80", .deny, nil, .protocolMismatch),
            ("Byte pattern of Probe", .deny, nil, .bytePattern),
            ("Weak TLS negotiated: TLS 1.0", .deny, nil, .weakTls),
            ("Protection is paused until 18:00, so every connection is allowed", .allow, nil, .paused),
            ("Filter is off, connection not evaluated", .allow, nil, .filterDisabled),
            ("Network address setup by macOS, always allowed", .allow, nil, .systemEssential),
            ("Monitoring mode: “Deny all → ads.example” would have denied it; the connection was allowed", .allow, id, .monitoring),
            ("Report only: “Blocked by blocklist “Trial” (matches *.ads.example)” would have denied it; the connection was allowed", .allow, nil, .reportOnly),
            ("Denied by you", .deny, nil, .oneTimeDecision),
            ("something nobody wrote", .deny, nil, .unknown),
        ]
        for (reason, action, rule, expected) in cases {
            let result = ConnectionExplainer.explain(entry: entry(reason, action: action, rule: rule), app: nil, engine: engine(), now: at)
            #expect(result.source == expected, "\(reason) read as \(result.source)")
            #expect(!result.suggestedFix.isEmpty, "\(expected) has a suggestion")
            for line in result.suggestedFix + result.suggestedCommands {
                let lowered = line.lowercased()
                #expect(!lowered.contains("turn off") && !lowered.contains("lockdown off") && !lowered.contains("disable protection") && !lowered.contains("mode set allow"), "\(line)")
            }
        }
        #expect(Set(cases.map(\.3)).count == ExplanationSource.allCases.count, "every source kind is covered")
    }

    @Test func aRuleBlockSuggestsANarrowAllowRuleAndTheCommandThatAddsIt() throws {
        let deny = rule(.deny, host: "ads.example", name: "No ads")
        let result = ConnectionExplainer.explain(entry: entry("No ads: Deny all → ads.example", rule: deny.id), app: app, engine: engine([deny]), now: at)
        #expect(result.suggestedFix.contains { $0.contains("Add an Allow rule for Probe to ads.example port 443") })
        let command = try #require(result.suggestedCommands.first { $0.contains("rules add") })
        #expect(command == #"echo '{"action":"allow","app":"test.probe","host":"ads.example","port":443}' | engfctl rules add --file -"#)
        #expect(result.suggestedCommands.contains("engfctl rules show \(deny.id.uuidString)"))
    }

    @Test func aPriorityRuleIsNotAdvisedWithARuleThatCannotWin() {
        let deny = rule(.deny, host: "ads.example", priority: true)
        let result = ConnectionExplainer.explain(entry: entry("Deny all → ads.example", rule: deny.id), app: app, engine: engine([deny]), now: at)
        #expect(result.suggestedFix.first?.contains("priority rule") == true)
        #expect(!result.suggestedCommands.contains { $0.contains("rules add") })
    }

    @Test func aBlocklistBlockNamesTheListAndTheEntryAndSuggestsAnException() throws {
        let list = Blocklist(name: "Trackers", source: .imported(path: "t.txt"), entries: [BlocklistEntry("*.ads.example")!])
        let result = ConnectionExplainer.explain(entry: entry("Blocked by blocklist “Trackers” (matches *.ads.example)", host: "x.ads.example"),
                                                 app: app, engine: engine(lists: [list]), now: at)
        #expect(result.listName == "Trackers" && result.listEntry == "*.ads.example")
        #expect(result.suggestedFix.contains { $0.contains("exception to list “Trackers”") })
        #expect(result.suggestedFix.contains { $0.contains("Keep the list on") })
        #expect(result.suggestedCommands.contains { $0.contains(#""host":"x.ads.example""#) })
        let json = try #require(try JSONSerialization.jsonObject(with: Data(result.render(json: true).utf8)) as? [String: Any])
        #expect((json["list"] as? [String: Any])?["entry"] as? String == "*.ads.example")
    }

    @Test func lockdownAndTheKillSwitchPointAtTheirOwnWayOut() {
        let lockdown = ConnectionExplainer.explain(entry: entry("Lockdown is on: only connections with an Allow rule go through"), app: nil, engine: engine(), now: at)
        #expect(lockdown.suggestedFix.contains { $0.contains("Lockdown is on") && $0.contains("Allow rule for Probe") })
        let kill = ConnectionExplainer.explain(entry: entry("VPN kill switch: this connection would not go through a VPN"), app: nil, engine: engine(), now: at)
        #expect(kill.suggestedFix.contains { $0.contains("Connect the VPN") })
    }

    @Test func anAlertThatTimedOutSaysHowLongTheFilterWaited() {
        var configuration = RuleEngine.Configuration()
        configuration.alertTimeout = 45
        let result = ConnectionExplainer.explain(entry: entry(Verdict.unansweredReason(allowed: false)), app: nil, engine: RuleEngine(configuration), now: at)
        #expect(result.suggestedFix.contains { $0.contains("45 seconds") })
    }

    @Test func anAlertDeniedWhileUnansweredAlertsAreAllowedPointsAtTheStrictRule() {
        var configuration = RuleEngine.Configuration(alertTimeout: 30, allowUnanswered: true)
        let denied = ConnectionExplainer.explain(entry: entry(Verdict.unansweredReason(allowed: false)), app: nil, engine: RuleEngine(configuration), now: at)
        #expect(denied.suggestedFix.contains { $0.contains("Block unless I allow") })
        configuration.allowUnanswered = false
        let plain = ConnectionExplainer.explain(entry: entry(Verdict.unansweredReason(allowed: false)), app: nil, engine: RuleEngine(configuration), now: at)
        #expect(!plain.suggestedFix.contains { $0.contains("Block unless I allow") })
    }

    @Test func aMonitoringRecordIsAdvisedAsTheBlockItWouldHaveBeen() {
        let deny = rule(.deny, host: "ads.example")
        let result = ConnectionExplainer.explain(
            entry: entry("Monitoring mode: “Deny all → ads.example” would have denied it; the connection was allowed", action: .allow, rule: deny.id),
            app: nil, engine: engine([deny], monitor: true), now: at)
        #expect(result.decision == .allow && result.source == .monitoring)
        #expect(result.suggestedFix.first?.contains("monitoring mode") == true)
        #expect(result.suggestedFix.contains { $0.contains("Add an Allow rule") })
    }


    @Test func saysWhenTheRuleIsGoneChangedOrOffSince() {
        let deny = rule(.deny, host: "ads.example")
        let recorded = entry("Deny all → ads.example", rule: deny.id)
        #expect(ConnectionExplainer.explain(entry: recorded, app: app, engine: engine([deny]), now: at).changedSince == nil)
        let gone = ConnectionExplainer.explain(entry: recorded, app: app, engine: engine(), now: at)
        #expect(gone.configurationChanged && gone.changedSince?.contains("no longer exists") == true)
        #expect(gone.rule?.exists == false && gone.rule?.sentence == "Deny all → ads.example", "the sentence is the recorded one")
        let edited = rule(.deny, host: "ads.example", modified: at.addingTimeInterval(60))
        var same = edited
        same.id = deny.id
        #expect(ConnectionExplainer.explain(entry: recorded, app: app, engine: engine([same]), now: at).changedSince?.contains("changed after") == true)
        var off = deny
        off.isEnabled = false
        let turnedOff = ConnectionExplainer.explain(entry: recorded, app: app, engine: engine([off]), now: at)
        #expect(turnedOff.changedSince?.contains("turned off") == true)
        #expect(turnedOff.changedSince?.contains("not what the rules say now") == true)
    }

    @Test func saysWhenTodaysRulesWouldDecideDifferently() {
        let deny = rule(.deny, host: "ads.example")
        var allow = deny
        allow.action = .allow
        let result = ConnectionExplainer.explain(entry: entry("Deny all → ads.example", rule: deny.id), app: app, engine: engine([allow]), now: at)
        #expect(result.today?.decision == .allow)
        #expect(result.changedSince?.contains("would allow it") == true)
        let sameToday = ConnectionExplainer.explain(entry: entry("Deny all → ads.example", rule: deny.id), app: app, engine: engine([deny]), now: at)
        #expect(sameToday.today?.decision == .deny && sameToday.changedSince == nil)
        let lockdownEnded = ConnectionExplainer.explain(entry: entry("Lockdown is on: only connections with an Allow rule go through"), app: app, engine: engine(), now: at)
        #expect(lockdownEnded.changedSince?.contains("would allow it") == true)
    }

    @Test func blocklistChangesAreNoticed() {
        let reason = "Blocked by blocklist “Trackers” (matches ads.example)"
        let kept = Blocklist(name: "Trackers", source: .imported(path: "t.txt"), entries: [BlocklistEntry("ads.example")!])
        #expect(ConnectionExplainer.explain(entry: entry(reason), app: app, engine: engine(lists: [kept]), now: at).changedSince == nil)
        #expect(ConnectionExplainer.explain(entry: entry(reason), app: app, engine: engine(), now: at).changedSince?.contains("no longer exists") == true)
        let emptied = Blocklist(name: "Trackers", source: .imported(path: "t.txt"), entries: [BlocklistEntry("other.example")!])
        #expect(ConnectionExplainer.explain(entry: entry(reason), app: app, engine: engine(lists: [emptied]), now: at).changedSince?.contains("no longer has the entry") == true)
        var off = kept
        off.isEnabled = false
        #expect(ConnectionExplainer.explain(entry: entry(reason), app: app, engine: engine(lists: [off]), now: at).changedSince?.contains("turned off") == true)
    }

    @Test func withoutARecordedApplicationNothingIsReplayed() {
        let result = ConnectionExplainer.explain(entry: entry("No rule matched: Silent Deny blocks it"), app: nil, engine: engine(), now: at)
        #expect(result.today == nil && result.changedSince == nil)
    }


    @Test func aWhatIfIsComputedNowAndListsTheOtherMatchingRules() throws {
        let deny = rule(.deny, host: "ads.example", name: "No ads")
        var narrower = rule(.allow, host: "ads.example")
        narrower.condition.port = .single(80)
        let at443 = ConnectionExplainer.explain(request: ConnectionRequest(app: app, host: "ads.example", ip: nil, port: 443), engine: engine([deny, narrower]), now: at)
        #expect(at443.origin == .computed && at443.logEntryID == nil && at443.decision == .deny && at443.source == .rule)
        #expect(at443.rule?.id == deny.id && at443.time == at && at443.changedSince == nil)
        #expect(at443.alsoMatching.isEmpty)
        let json = try #require(try JSONSerialization.jsonObject(with: Data(at443.render(json: true).utf8)) as? [String: Any])
        #expect(json["origin"] as? String == "computed" && json["log_entry_id"] is NSNull)
        let none = ConnectionExplainer.explain(request: ConnectionRequest(app: app, host: "fine.example", ip: nil, port: 443), engine: engine(mode: .silentDeny), now: at)
        #expect(none.source == .mode && none.decision == .deny && none.suggestedCommands.contains { $0.contains(#""host":"fine.example""#) })
    }

    @Test func aWhatIfInMonitoringModeSaysSo() {
        let deny = rule(.deny, host: "ads.example")
        let result = ConnectionExplainer.explain(request: ConnectionRequest(app: app, host: "ads.example", ip: nil, port: 443), engine: engine([deny], monitor: true), now: at)
        #expect(result.source == .monitoring && result.decision == .allow && result.rule?.id == deny.id)
    }

    @Test func aHostWithAQuoteCannotBreakOutOfTheSuggestedCommand() throws {
        let result = ConnectionExplainer.explain(entry: entry("No rule matched: Silent Deny blocks it", host: "a'b;rm -rf ~"), app: nil, engine: engine(), now: at)
        let command = try #require(result.suggestedCommands.first)
        #expect(command.contains("'\\''") && !command.contains("a'b"))
    }
}
