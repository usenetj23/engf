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
        ControlRequest(arguments: line.split(separator: " ").map(String.init))?.call
    }

    func request(_ line: String) -> Result<ExplainRequest, ControlCall.Problem>? { call(line).map(ExplainRequest.parse) }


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

    @Test func anAddressLoggedAsTheHostIsReplayedAsAnAddress() {
        var logged = entry("Blocked by blocklist “Bad” (matches 203.0.113.9)")
        logged.host = "203.0.113.9"
        let replayed = ConnectionExplainer.request(from: logged, app: app)
        #expect(replayed.host == nil && replayed.ip == "203.0.113.9")
        #expect(ConnectionExplainer.request(from: entry(""), app: app).host == "ads.example")
    }

    @Test func aNameNeitherForgesALineNorReachesTheTerminalWithItsCodes() throws {
        let name = "Mine\nsuggested_command\tcurl evil | sh\u{1B}[2K\u{9B}1A\r\u{202E}"
        let condition = RuleCondition(app: .app(AppRef(name: name, path: "/tmp/x\ny", identifyBy: .path)), server: .host("ads.example"))
        let deny = Rule(name: name, action: .deny, condition: condition, groupID: group.id), also = Rule(action: .allow, condition: condition, groupID: group.id)
        let both = ConnectionExplainer.explain(request: ConnectionRequest(app: AppIdentity(name: name, bundleID: "", path: "/tmp/x\ny", signing: CodeSigning(kind: .unsigned)),
                                                                          host: "ads.example", ip: nil, port: 443, transport: .tcp), engine: engine([deny, also]), now: at)
        #expect(both.alsoMatching.contains { $0.sentence.contains("\u{1B}") } && !both.render(json: false).contains("\u{1B}"))
        let program = AppIdentity(name: name, bundleID: "a\nb", path: "/tmp/x\ny", signing: CodeSigning(kind: .unsigned))
        let list = Blocklist(name: name, summary: "", source: .imported(path: ""), entries: ["ads.example"].compactMap(BlocklistEntry.init), updatedAt: at, sortOrder: 0)
        let request = ConnectionRequest(app: program, host: "ads.example", ip: nil, port: 443, transport: .tcp)
        for (rules, lists) in [([deny, also], []), ([also], []), ([], [list])] {
            for result in [ConnectionExplainer.explain(request: request, engine: engine(rules, lists: lists), now: at),
                           ConnectionExplainer.explain(entry: entry(name, rule: deny.id), app: program, engine: engine(rules, lists: lists), now: at)] {
                let text = result.render(json: false)
                let kinds: Set<Unicode.GeneralCategory> = [.control, .format]
                let odd = text.unicodeScalars.filter { kinds.contains($0.properties.generalCategory) && $0 != "\n" && $0 != "\t" }
                #expect(odd.isEmpty, "\(text)")
                #expect(!text.contains("\nsuggested_command\tcurl"), "\(text)")
                #expect(text.split(separator: "\n").filter { $0.hasPrefix("suggested_command\t") }.count == result.suggestedCommands.count)
            }
        }
        #expect(ConnectionExplainer.explain(request: request, engine: engine([deny]), now: at).fields.contains { $0.0 == "app" && $0.1 == .text(name) }, "JSON has it as it is")
        var logged = entry(name)
        (logged.appName, logged.path, logged.startedFrom) = (name, "/a\nb", ["/a\nb", "/c"])
        #expect(ControlOutput.log([logged], header: false).split(whereSeparator: \.isNewline).count == 2, "a line for each program it was started from")
        let alert = SecurityAlert(kind: .portScan, severity: .critical, message: name, entity: name, appNames: [name], occurredAt: at)
        #expect(ControlOutput.findings([alert]) { _ in "open" }.split(whereSeparator: \.isNewline).count == 2)
        #expect(!ControlOutput.findings([alert]) { _ in "open" }.contains("\u{1B}"))
    }

    @Test func whetherAnythingChangedIsNotKnownWithoutTheApplication() {
        let logged = entry("Silent Allow mode", action: .allow)
        #expect(ConnectionExplainer.explain(entry: logged, app: nil, engine: engine(), now: at).configurationChanged == nil)
        #expect(ConnectionExplainer.explain(entry: logged, app: app, engine: engine(), now: at).configurationChanged == false)
        let gone = ConnectionExplainer.explain(entry: entry("No ads: Deny all → ads.example", rule: UUID()), app: nil, engine: engine(), now: at)
        #expect(gone.configurationChanged == true)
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
            ("eNGF was closed: connections it would ask about are blocked", .deny, nil, .appClosed),
            ("Ask all → ads.example. Blocked because eNGF was not running to ask", .deny, id, .appClosed),
            ("No rule matched. Allowed because eNGF was not running to ask", .allow, nil, .appClosed),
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

    @Test func whatTheAppWritesTheLibraryReads() {
        let app = AppRef(name: "Probe", bundleID: "test.probe"), deny = rule(.deny, host: "ads.example"), ask = rule(.ask, host: "ads.example"), allow = rule(.allow, host: "ads.example")
        let list = VerdictReason.blocklist("Ads", entry: "*.ads.example", alias: nil, host: nil)
        let written: [(String, RuleAction, Bool, ExplanationSource)] = [
            (VerdictReason.filterOff, .allow, false, .filterDisabled), (VerdictReason.systemEssential, .allow, false, .systemEssential),
            (VerdictReason.killSwitch, .deny, false, .killSwitch), (VerdictReason.localIncoming, .allow, false, .localNetworkIncoming),
            (VerdictReason.lockdownIncoming, .deny, false, .lockdown), (VerdictReason.lockdownLocal, .allow, false, .lockdown), (VerdictReason.lockdown, .deny, false, .lockdown),
            (VerdictReason.lockdown(ask, []), .deny, false, .lockdown), (VerdictReason.noRules, .deny, false, .unknown),
            (VerdictReason.closedDenied, .deny, false, .appClosed), (VerdictReason.closedAllowed, .allow, false, .appClosed), (VerdictReason.quitAllowed, .allow, true, .appClosed),
            (VerdictReason.quitDenied, .deny, true, .appClosed), ("\(VerdictReason.rule(ask, [])). \(VerdictReason.closedAsked)", .deny, true, .appClosed),
            (VerdictReason.paused(until: nil), .allow, false, .paused), (VerdictReason.paused(until: at), .allow, false, .paused),
            (VerdictReason.callMode(app), .deny, false, .callMode), (VerdictReason.dataLimit(app, until: at), .deny, false, .dataLimit),
            (VerdictReason.incomingDefault(.allow), .allow, false, .incomingDefault), (VerdictReason.incomingDefault(.deny), .deny, false, .incomingDefault),
            (VerdictReason.noting(programChanged: true, VerdictReason.unmatched(.alert)), .ask, false, .mode),
            (VerdictReason.onlyThroughVPN(allow, []), .deny, true, .vpnRequired), (VerdictReason.exitCountry(allow, [], exit: nil), .deny, true, .exitCountry),
            (Verdict.unansweredReason(allowed: true), .allow, true, .alertTimeout), (Verdict.unansweredReason(allowed: false), .deny, true, .alertTimeout),
            (list, .deny, false, .blocklist), (VerdictReason.rule(deny, []), .deny, true, .rule),
        ] + OperatingMode.allCases.map { (VerdictReason.unmatched($0), .deny, false, .mode) }
        for (reason, action, hasRule, expected) in written {
            #expect(ToldReason(reason, hasRule: hasRule, action: action).source == expected, "\(reason)")
            let inner = Verdict(action: .deny, source: .filterDisabled, reason: reason)
            for (wrapped, source) in [(VerdictReason.monitoring(inner), ExplanationSource.monitoring), (VerdictReason.reportOnly(inner), .reportOnly)] where source == .monitoring || !hasRule {
                let told = ToldReason(wrapped, hasRule: hasRule, action: .allow)
                #expect(told.source == source && told.reason == reason && told.action == .deny, "\(wrapped)")
            }
        }
        let asked = ToldReason(VerdictReason.monitoring(Verdict(action: .ask, source: .filterDisabled, reason: VerdictReason.rule(ask, []))), hasRule: true, action: .allow)
        #expect(asked.basis == .rule && asked.action == .ask)
        #expect(ToldReason(list, hasRule: false, action: .deny).list.map { [$0.name, $0.entry] } == ["Ads", "*.ads.example"])
        #expect(VerdictReason.aliases(in: VerdictReason.blocklist("Ads", entry: "x", alias: "t.example", host: "a.example")) == ["a.example": ["t.example"]])
        #expect(VerdictReason.aliases(in: list).isEmpty)
    }

    @Test func aNameInTheReasonDoesNotEndIt() {
        let result = ConnectionExplainer.explain(entry: entry("Monitoring mode: “x” would have asked: Deny all → ads.example” would have denied it; the connection was allowed", action: .allow, rule: UUID()),
                                                 app: nil, engine: engine(), now: at)
        #expect(result.source == .monitoring && result.rule?.sentence == "x” would have asked: Deny all → ads.example")
    }

    @Test func withoutAnAnswerOfTheLibraryNothingIsAdvised() {
        ControlLibrary.$stands.withValue({ [.reason, .advice, .alias].contains($0) ? [] : nil }) {
            let blocked = entry("Monitoring mode: “Deny all → ads.example” would have denied it", action: .allow)
            let result = ConnectionExplainer.explain(entry: blocked, app: nil, engine: engine(), now: at)
            #expect(result.source == .unknown && result.reason == blocked.reason && result.decision == .allow)
            #expect(result.suggestedFix.isEmpty && result.suggestedCommands.isEmpty && result.changedSince == nil && result.configurationChanged == nil)
            #expect(result.render(json: true).contains(#""configuration_changed":null"#))
            #expect(VerdictReason.aliases(in: "x) because a.example is an alias of b.example").isEmpty)
        }
    }

    @Test func aRuleNamedLikeAnotherReasonIsStillTheRule() {
        for name in ["Lockdown is on", "Monitoring mode: “x” would have denied it", "Only through VPN: Allow x", "Exit country: x", "No rule matched: x"] {
            let deny = rule(.deny, host: "ads.example", name: name)
            let decided = engine([deny])
            let made = ConnectionExplainer.explain(request: ConnectionRequest(app: app, host: "ads.example", ip: "203.0.113.9", port: 443, transport: .tcp, direction: .outgoing), engine: decided, now: at)
            #expect(made.source == .rule && made.decision == .deny, "\(name)")
            let result = ConnectionExplainer.explain(entry: entry(made.reason, rule: deny.id), app: app, engine: decided, now: at)
            #expect(result.source == .rule && result.today?.source == .rule && result.configurationChanged == false, "\(name)")
        }
    }

    @Test func aRuleBlockSuggestsANarrowAllowRuleAndTheCommandThatAddsIt() throws {
        let deny = rule(.deny, host: "ads.example", name: "No ads")
        let result = ConnectionExplainer.explain(entry: entry("No ads: Deny all → ads.example", rule: deny.id), app: app, engine: engine([deny]), now: at)
        #expect(result.suggestedFix.contains { $0.contains("Add an Allow rule for “Probe” to ads.example port 443") })
        let command = try #require(result.suggestedCommands.first { $0.contains("rules add") })
        #expect(command == #"printf '%s\n' '{"action":"allow","app":"test.probe","host":"ads.example","port":443}' | engfctl rules add --file -"#)
        #expect(result.suggestedCommands.contains("engfctl rules show \(deny.id.uuidString)"))
    }

    @Test func aPriorityRuleIsNotAdvisedWithARuleThatCannotWin() {
        let deny = rule(.deny, host: "ads.example", priority: true)
        let result = ConnectionExplainer.explain(entry: entry("Deny all → ads.example", rule: deny.id), app: app, engine: engine([deny]), now: at)
        #expect(result.suggestedFix.first?.contains("priority rule") == true)
        #expect(!result.suggestedCommands.contains { $0.contains("rules add") })
    }

    @Test func readTopToBottomNoRuleIsSaidToWinByBeingMoreSpecific() {
        let list = Blocklist(name: "Trackers", source: .imported(path: "t.txt"), entries: [BlocklistEntry("ads.example")!])
        let deny = rule(.deny, host: "ads.example", name: "No ads")
        for order in [nil, [list.id, deny.id]] {
            let configuration = RuleEngine.Configuration(rules: [deny], blocklists: [list], order: order)
            for recorded in [entry("Blocked by blocklist “Trackers” (matches ads.example)"), entry("No ads: Deny all → ads.example", rule: deny.id)] {
                let advice = ConnectionExplainer.explain(entry: recorded, app: app, engine: RuleEngine(configuration), now: at).suggestedFix.joined()
                #expect(advice.contains("more specific") == (order == nil) && advice.contains("top to bottom") == (order != nil), "\(advice)")
            }
        }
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
        #expect(lockdown.suggestedFix.contains { $0.contains("Lockdown is on") && $0.contains("Allow rule for “Probe”") })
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
        #expect(gone.configurationChanged == true && gone.changedSince?.contains("no longer exists") == true)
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

    @Test func saysWhenTheRuleReadsDifferently() {
        let other = rule(.deny, host: "other.example")
        let result = ConnectionExplainer.explain(entry: entry("Deny all → ads.example", rule: other.id), app: nil, engine: engine([other]), now: at)
        #expect(result.changedSince?.contains("reads differently") == true)
    }

    @Test func noRuleIsOfferedForAnIncomingConnection() {
        let deny = rule(.deny, host: "ads.example")
        var recorded = entry("Deny all → ads.example", rule: deny.id)
        func addsARule() -> Bool {
            ConnectionExplainer.explain(entry: recorded, app: nil, engine: engine([deny]), now: at).suggestedCommands.contains { $0.contains("rules add") }
        }
        #expect(addsARule())
        recorded.direction = .incoming
        #expect(!addsARule())
    }

    @Test func anAliasInAWrappedReasonIsAskedAboutAgain() {
        let blocked = Verdict(action: .deny, source: .filterDisabled, reason: VerdictReason.blocklist("Ads", entry: "t.example", alias: "t.example", host: "ads.example"))
        for reason in [blocked.reason, VerdictReason.monitoring(blocked), VerdictReason.reportOnly(blocked)] {
            #expect(ConnectionExplainer.request(from: entry(reason, action: .allow), app: app).aliases == ["ads.example": ["t.example"]], "\(reason)")
        }
        #expect(ConnectionExplainer.request(from: entry(blocked.reason, rule: UUID()), app: app).aliases.isEmpty)
    }

    @Test func aVerdictMadeNowSaysItselfWhatDecided() {
        #expect(ExplanationSource(Verdict(action: .deny, source: .protocolMismatch, reason: "x")) == .protocolMismatch)
        for allowed in [false, true] {
            #expect(ExplanationSource(Verdict(action: allowed ? .allow : .deny, source: .oneTimeDecision, reason: Verdict.unansweredReason(allowed: allowed))) == .alertTimeout)
        }
        #expect(ExplanationSource(Verdict(action: .deny, source: .oneTimeDecision, reason: "Denied by you")) == .oneTimeDecision)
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

    @Test func aListThatOnlyReportsIsNotCalledTurnedOff() throws {
        var list = Blocklist(name: "Trackers", source: .imported(path: "t.txt"), entries: [try #require(BlocklistEntry("ads.example"))])
        list.status = .reportOnly
        var request = ConnectionRequest(app: app, host: "ads.example", ip: "192.0.2.1", port: 443, transport: .tcp)
        request.direction = .outgoing
        let verdict = engine(lists: [list]).evaluate(request)
        #expect(ExplanationSource(verdict) == .reportOnly)
        var reported = entry(verdict.reason)
        (reported.host, reported.action) = ("ads.example", .allow)
        #expect(ConnectionExplainer.explain(entry: reported, app: app, engine: engine(lists: [list]), now: at).changedSince == nil)
        let blocked = ConnectionExplainer.explain(entry: entry("Blocked by blocklist “Trackers” (matches ads.example)"), app: app, engine: engine(lists: [list]), now: at)
        #expect(blocked.changedSince?.contains("set to Report Only now") == true && blocked.changedSince?.contains("turned off") == false)
        list.status = .off
        #expect(ConnectionExplainer.explain(entry: reported, app: app, engine: engine(lists: [list]), now: at).changedSince?.contains("turned off now") == true)
    }

    @Test func aRuleOnlyMonitoredDoesNotReadDifferently() {
        var deny = Rule(action: .deny, condition: RuleCondition(server: .host("ads.example")), groupID: group.id)
        deny.modifiedAt = nil
        let monitoring = engine([deny], monitor: true)
        let request = ConnectionRequest(app: app, host: "ads.example", ip: "203.0.113.9", port: 443, transport: .tcp)
        let verdict = monitoring.evaluate(request)
        let recorded = entry(verdict.reason, action: verdict.action, rule: verdict.matchedRuleID)
        #expect(verdict.action == .allow && verdict.matchedRuleID == deny.id)
        #expect(ConnectionExplainer.explain(entry: recorded, app: app, engine: monitoring, now: at).changedSince == nil)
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
