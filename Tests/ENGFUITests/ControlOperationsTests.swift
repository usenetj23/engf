import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("engfctl operations") struct ControlOperationsTests {
    private func model(allowChanges: Bool = true) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.groups = [RuleGroup(name: "Work")]
        m.isLoaded = true
        if allowChanges { m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false } }
        return m
    }

    private func run(_ m: AppModel, _ line: String, file: String? = nil) async -> ControlResponse {
        guard var request = ControlRequest(arguments: line.split(separator: " ").map(String.init)) else {
            return ControlResponse(ok: false, output: "usage", exit: ControlExit.usage)
        }
        request.payload = file
        return await m.handleControl(request)
    }

    @Test func namesStayOnTheirLine() async throws {
        let m = try model(), name = "Mine\nok\u{1B}[2J\u{9B}2J\u{202E}"
        m.groups.append(RuleGroup(name: name))
        m.profiles.append(Profile(name: name))
        m.rules.append(Rule(name: name, action: .deny, condition: RuleCondition(app: .app(AppRef(name: name, path: "/a\nb", identifyBy: .path)), server: .host("a.example")), groupID: m.groups[1].id))
        for (line, count) in [("group list", 2), ("profile list", m.profiles.count), ("rules list", 1), ("status", nil)] as [(String, Int?)] {
            let answer = await run(m, line), text = answer.output
            #expect(answer.ok, "\(line): \(text)")
            #expect(!["\u{1B}", "\u{9B}", "\u{202E}"].contains { text.unicodeScalars.contains($0) } && !text.contains("\nok"), "\(line): \(text)")
            if let count { #expect(text.split(separator: "\n").count == count, "\(line): \(text)") }
        }
        let row = await run(m, "rules list").output
        let condition = try JSONDecoder().decode(RuleCondition.self, from: Data((row.split(separator: "\t").last ?? "").utf8))
        #expect(condition == m.rules[0].condition, "written as numbers, so it reads the same")
        let listed = await run(m, "group list --json")
        #expect(!listed.output.unicodeScalars.contains("\u{9B}"))
        #expect(try objects(listed).contains { $0["name"] as? String == name })
        #expect(await run(m, "group delete \(m.groups[1].id.uuidString)").output.contains("\n") == false)
    }

    @Test func aNameFromAListIsFound() async throws {
        let m = try model()
        let names = ["Wo\u{200B}rk", "⚙\u{FE0F} Dev", "👨\u{200D}💻 Home", "My  Group", "My Group"]
        m.groups += names.map { RuleGroup(name: $0) }
        m.profiles += names.map { Profile(name: $0) }
        func off(_ target: String) async -> ControlResponse { await m.handleControl(ControlRequest(command: .groupOff, target: target)) }
        let shown = await run(m, "group list").output.split(separator: "\n").map { $0.split(separator: "\t").map(String.init) }
        #expect(Set(shown.map { $0[1] }).count == names.count, "only the two groups that differ by a space look the same: \(shown)")
        #expect(await off("Work").ok)
        #expect(m.groups.map(\.isEnabled) == [false, true, true, true, true, true])
        for (index, row) in shown.enumerated().dropFirst() {
            let isTwice = row[1] == "My Group"
            let answer = await off(row[1])
            #expect(answer.ok != isTwice && (!isTwice || answer.output.contains("identifier")), "\(row): \(answer.output)")
            #expect(m.groups[index].isEnabled == isTwice)
            #expect(await off(row[2]).ok && !m.groups[index].isEnabled)
        }
        #expect(await !off("Nobody").ok)
        let use = { (target: String) in await m.handleControl(ControlRequest(command: .profileUse, target: target)) }
        #expect(await use("⚙\u{FE0F} Dev").ok && m.activeProfile?.name == names[1])
        #expect(await !use("My  Group").ok)
        #expect(await use(m.profiles.last?.id.uuidString ?? "").ok && m.activeProfileID == m.profiles.last?.id)
    }

    @Test func noFileOrErrorBringsACode() async throws {
        let m = try model(), name = "Mine\nok\u{9B}2J"
        m.groups.append(RuleGroup(name: name))
        let exported = await run(m, "rules export").output
        #expect(!exported.unicodeScalars.contains("\u{9B}") && exported.contains("\\u009b"))
        #expect(try RulesArchive.decode(Data(exported.utf8)).groups.contains { $0.name == name })
        let reply = AppModel.controlReply(RuleFileImport.ImportError.allSkipped([name]))
        #expect(!reply.output.contains("\n") && !reply.output.unicodeScalars.contains("\u{9B}") && reply.output.contains("Mine ok"))
    }

    private func objects(_ response: ControlResponse) throws -> [[String: Any]] {
        try #require(try JSONSerialization.jsonObject(with: Data(response.output.utf8)) as? [[String: Any]])
    }

    @Test(.timeLimit(.minutes(5))) func oneUpdateOfListsAtATime() async throws {
        let m = try model()
        m.blocklists = [Blocklist(name: "Ads", source: .remote(url: URL(string: "https://lists.example/a.txt")!))]
        let (gate, open) = AsyncStream<Void>.makeStream()
        m.fetchBlocklist = { _, _, _, _ in
            for await _ in gate { break }
            throw URLError(.timedOut)
        }
        let first = Task { await run(m, "blocklist update") }
        while !m.isControlUpdating { try await Task.sleep(for: .milliseconds(5)) }
        let second = await run(m, "blocklist update")
        #expect(!second.ok && second.exit == ControlExit.tryLater && second.output.contains("already running"))
        #expect(await run(m, "blocklist list").ok)
        open.finish()
        #expect(await first.value.output.hasPrefix("Ads: ") && !m.isControlUpdating)
        #expect(await run(m, "blocklist update").output.hasPrefix("Ads: "))
    }

    @Test func changesAndHistoryNeedTheSettingAndTheLock() async throws {
        let m = try model(allowChanges: false)
        for line in ["rules add --file x", "group add Home", "pause 5m", "mode set deny", "log query", "traffic summary", "incident list"] {
            let r = await run(m, line, file: #"{"action":"deny"}"#)
            #expect(!r.ok && r.exit == ControlExit.refused, "\(line): \(r.output) \(String(describing: r.exit))")
        }
        #expect(m.rules.isEmpty && m.groups.count == 1 && m.pause == nil)
        #expect(await run(m, "rules list").ok, "configuration stays readable as before")
        m.updateSettings { $0.commandLineMayChange = true; $0.commandLineAsksFirst = false; $0.settingsEditingProtected = true }
        m.lockSettings()
        let locked = await run(m, "group add Home")
        #expect(!locked.ok && locked.exit == ControlExit.refused && locked.output.contains("locked"))
        #expect(m.groups.count == 1)
        #expect(await run(m, "lockdown on").ok, "tightening works while locked")
        #expect(m.lockdown)
        #expect(await run(m, "lockdown off").exit == ControlExit.refused)
        m.updateSettings { $0.lockHidesContent = true }
        #expect(await run(m, "rules list --json").exit == ControlExit.refused)
        #expect(await run(m, "rules list").ok == false)
        #expect(await run(m, "status --json").ok)
        m.setLockdown(false)
        #expect(await run(m, "lockdown on").ok, "the panic switch works while content is hidden too")
        #expect(m.lockdown)
    }

    @Test func addsShowsEditsMovesAndDeletesARule() async throws {
        let m = try model()
        let added = await run(m, "rules add --json", file: #"{"action":"deny","host":"ads.example.com","name":"Ads"}"#)
        #expect(added.ok, "\(added.output)")
        let rule = try #require(m.rules.first)
        #expect(rule.action == .deny && rule.name == "Ads" && m.groups.contains { $0.id == rule.groupID })
        let list = try objects(await run(m, "rules list --json"))
        #expect(list.count == 1 && list[0]["id"] as? String == rule.id.uuidString && list[0]["action"] as? String == "deny")
        #expect(list[0]["condition"] is [String: Any] && list[0]["enabled"] as? Bool == true)
        let show = await run(m, "rules show Ads --json")
        let shown = try #require(try JSONSerialization.jsonObject(with: Data(show.output.utf8)) as? [String: Any])
        #expect(shown["group"] as? String == "Work" && shown["name"] as? String == "Ads")
        #expect(await run(m, "rules disable \(rule.id.uuidString.prefix(8))").ok)
        #expect(m.rule(id: rule.id)?.isEnabled == false)
        #expect(await run(m, "rules edit Ads --name Renamed --action allow --priority off").ok)
        #expect(m.rule(id: rule.id)?.name == "Renamed" && m.rule(id: rule.id)?.action == .allow)
        #expect(await run(m, "rules edit Renamed --action sideways").exit == ControlExit.usage)
        #expect(await run(m, "rules edit Renamed").exit == ControlExit.usage, "nothing to change")
        #expect(await run(m, "group add Home").ok)
        #expect(await run(m, "rules move Renamed --group Home").ok)
        #expect(m.group(id: m.rule(id: rule.id)?.groupID ?? UUID())?.name == "Home")
        #expect(await run(m, "rules move Renamed").exit == ControlExit.usage)
        #expect(await run(m, "rules delete nothing").exit == ControlExit.notFound)
        #expect(await run(m, "rules delete Renamed").ok && m.rules.isEmpty)
    }

    @Test func badRuleJSONChangesNothing() async throws {
        let m = try model()
        for body in ["not json", #"{"action":"deny","bogus":1}"#, #"{"action":"deny","host":"bad host name"}"#, #"{"host":"a.example"}"#,
                     #"[{"action":"deny"},{"action":"nope"}]"#] {
            let r = await run(m, "rules add", file: body)
            #expect(!r.ok, "\(body)")
        }
        #expect(m.rules.isEmpty)
        let export = await run(m, "rules add", file: String(decoding: try m.exportRulesJSON(), as: UTF8.self))
        #expect(!export.ok && export.output.contains("rules import"))
    }

    @Test func everyChangeLeavesAnAuditEntry() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("audit-\(UUID().uuidString).jsonl")
        defer { try? FileManager.default.removeItem(at: url) }
        let m = try model()
        m.auditLog = AuditLog(url: url)
        #expect(await run(m, "group add Home").ok)
        #expect(await run(m, "settings set show-alerts off").ok)
        #expect(await run(m, "group list").ok)
        m.auditLog?.flush()
        let log = try String(contentsOf: url, encoding: .utf8)
        #expect(log.contains("command line group add") && log.contains("Home"))
        #expect(log.contains("command line setting") && log.contains("show-alerts"))
        #expect(!log.contains("command line group list"), "reading is not audited")
        if case .intact(let entries)? = m.auditLog?.verify() { #expect(entries >= 2) } else { Issue.record("audit log broken") }
    }

    @Test func objectsRoundTripAndAreValidated() async throws {
        let m = try model()
        #expect(await run(m, "hostgroup add Telephony --kind application --entries sip.example.com --ports 5060/udp,5061").ok)
        #expect(m.hostGroups.first?.kind == .application && m.hostGroups.first?.ports == ["5060/udp", "5061"])
        #expect(!(await run(m, "hostgroup add Bad --entries not_a_host!!")).ok)
        #expect(!(await run(m, "hostgroup add Telephony")).ok, "name taken")
        #expect(!(await run(m, "hostgroup add Plain --ports 80")).ok, "ports only for own applications")
        #expect(m.hostGroups.count == 1)
        let hosts = try objects(await run(m, "hostgroup list --json"))
        #expect(hosts.first?["kind"] as? String == "application" && hosts.first?["ports"] as? [String] == ["5060/udp", "5061"])
        #expect(await run(m, "portgroup add Mail --entries 25,587").ok && m.portGroups.first?.entries == ["25", "587"])
        #expect(!(await run(m, "portgroup add Wrong --entries 99999999")).ok)
        #expect(await run(m, "schedule add Nights --days mon,tue --windows 22:00-06:00").ok)
        #expect(m.schedules.first?.weekdays == [2, 3] && m.schedules.first?.windows == [.init(start: 1_320, end: 360)])
        #expect(!(await run(m, "schedule add Broken --windows 25:00-26:00")).ok && m.schedules.count == 1, "nothing left behind")
        #expect(await run(m, "group rename Work Office").ok && m.groups.first?.name == "Office")
        #expect(await run(m, "hostgroup delete Telephony").ok && m.hostGroups.isEmpty)
        #expect(await run(m, "hostgroup delete Telephony").exit == ControlExit.notFound)
    }

    @Test func aGroupARuleUsesIsNotDeletedFromUnderIt() async throws {
        let m = try model()
        let hosts = m.addHostGroup(name: "Bad", entries: ["evil.example"])
        m.addRule(Rule(action: .deny, condition: RuleCondition(server: .group(hosts.id)), groupID: m.groups[0].id))
        #expect(!(await run(m, "hostgroup delete Bad")).ok && m.hostGroups.count == 1 && m.rules.count == 1)
    }

    @Test func settingsShowSecretsMaskedAndRefuseWhatIsNotAllowed() async throws {
        let m = try model()
        m.updateSettings { $0.threatIntelAPIKey = "SECRET-VALUE"; $0.dnsUpstreamURL = "https://dns.example/dns-query?token=SECRET" }
        let all = await run(m, "settings get --json")
        #expect(all.ok && !all.output.contains("SECRET"))
        let rows = try objects(all)
        #expect(rows.first { $0["name"] as? String == "threat-intel-key" }?["value"] as? String == "set")
        #expect(rows.first { $0["name"] as? String == "dns-upstream" }?["value"] as? String == "https://dns.example")
        #expect(!(await run(m, "settings set threat-intel-key abc")).ok)
        let commandLineEnabled = m.settings.commandLineEnabled
        #expect(!(await run(m, "settings set command-line-enabled off")).ok && m.settings.commandLineEnabled == commandLineEnabled)
        #expect(!(await run(m, "settings set history-retention-days 0")).ok)
        #expect(await run(m, "settings set history-retention-days 30").ok && m.settings.historyRetentionDays == 30)
        #expect(!(await run(m, "settings set alert-timeout 5")).ok)
        #expect(!(await run(m, "settings set alert-timeout 3600")).ok)
        #expect(await run(m, "settings set alert-timeout 600").ok && m.settings.alertTimeout == 600)
        #expect(await run(m, "settings get show-alerts").output.contains("show-alerts"))
        #expect(await run(m, "settings get nope").exit == ControlExit.notFound)
        #expect(await run(m, "dns show --json").output.contains("SECRET") == false)
    }

    @Test func modesPauseAndDetectionsGoThroughTheModel() async throws {
        let m = try model()
        #expect(await run(m, "mode set deny").ok && m.mode == .silentDeny)
        #expect(!(await run(m, "mode set sideways")).ok)
        #expect(await run(m, "pause 30m").ok && m.pause != nil)
        for bad in ["pause 0m", "pause 25h", "pause 2d", "pause forever", "pause 30s"] { #expect(!(await run(m, bad)).ok, "\(bad)") }
        #expect(await run(m, "resume").ok && m.pause == nil)
        #expect(await run(m, "detection set beacon --priority critical --notify on").ok)
        #expect(m.detectionPolicy(for: .beacon).priority == .critical && m.detectionPolicy(for: .beacon).notify)
        #expect(!(await run(m, "detection set canaryTampered --block forever")).ok, "not a host")
        #expect(await run(m, "detection set beacon --capture on").ok && m.detectionPolicy(for: .beacon).capture)
        #expect(!(await run(m, "detection set canaryTampered --capture on")).ok, "not a host")
        #expect(await run(m, "detection set beacon --enabled off").ok && !m.isDetectionEnabled(.beacon))
        let kinds = try objects(await run(m, "detection list --json"))
        #expect(kinds.count == SecurityAlertKind.allCases.count && kinds.first { $0["kind"] as? String == "beacon" }?["enabled"] as? Bool == false)
        let status = try #require(try JSONSerialization.jsonObject(with: Data(await run(m, "status --json").output.utf8)) as? [String: Any])
        #expect(status["mode"] as? String == "deny" && status["lockdown"] as? Bool == false)
    }

    @Test func servicesAndBlocklistsSwitch() async throws {
        let m = try model()
        let service = try #require(ServiceCatalog.all.first)
        #expect(await run(m, "service block \(service.id)").ok)
        #expect(m.isServiceBlocked(service))
        let listed = try objects(await run(m, "service list --json"))
        #expect(listed.first { $0["id"] as? String == service.id }?["blocked"] as? Bool == true)
        #expect(await run(m, "service unblock \(service.name)").ok && !m.isServiceBlocked(service))
        #expect(await run(m, "service block nothing").exit == ControlExit.notFound)
        #expect(await run(m, "blocklist on nothing").exit == ControlExit.notFound)
        #expect(await run(m, "blocklist update").output == "no subscribed lists")
    }

    @Test func logQueryUsesTheLogsScreenCriteriaAndFormats() async throws {
        let m = try model()
        let query = try AppModel.controlLogQuery(ControlCall(path: ["log", "query"], options: [
            "action": ["deny"], "host": ["a.example", "b.example"], "port": ["443"], "protocol": ["tcp"], "text": ["x"]]))
        #expect(query.action == .deny && query.text == "x" && query.values(of: .host) == ["a.example", "b.example"])
        #expect(query.values(of: .port) == ["443"] && query.values(of: .transport) == ["tcp"])
        for bad in [["port": ["70000"]], ["protocol": ["gopher"]], ["direction": ["sideways"]], ["action": ["ask"]]] {
            #expect(throws: ControlFailure.self) { _ = try AppModel.controlLogQuery(ControlCall(path: ["log", "query"], options: bad)) }
        }
        #expect(await run(m, "log query --limit 0").exit == ControlExit.usage)
        #expect(await run(m, "log query --since soon").exit == ControlExit.usage)
        #expect(await run(m, "log query --format xml").exit == ControlExit.usage)
        let csv = await run(m, "log query")
        #expect(csv.ok && csv.output.hasPrefix("time,action"), "\(csv.output)")
        #expect(await run(m, "log query --json").output == "[]")
        let entry = LogEntry(at: Date(), appID: "a", appName: "curl", action: .deny, host: "x.example", ip: "1.2.3.4", port: 443,
                             transport: .tcp, direction: .outgoing, interface: "en0", country: "NL", reason: "rule",
                             startedFrom: ["/bin/zsh", "/sbin/launchd"])
        let json = try #require(try JSONSerialization.jsonObject(with: Data(AppModel.controlLogJSON([entry]).utf8)) as? [[String: Any]])
        #expect(json[0]["application"] as? String == "curl" && json[0]["port"] as? Int == 443 && json[0]["action"] as? String == "deny")
        #expect(json[0]["started_from"] as? [String] == ["/bin/zsh", "/sbin/launchd"])
    }

    @Test func trafficSummaryHasTheDocumentedShape() async throws {
        let m = try model()
        let summary = try #require(try JSONSerialization.jsonObject(with: Data(await run(m, "traffic summary --range h1 --json").output.utf8)) as? [String: Any])
        for key in ["range", "bytesIn", "bytesOut", "connections", "denied", "topApplications", "topDestinations"] { #expect(summary[key] != nil, "\(key)") }
        #expect(await run(m, "traffic summary --range decade").exit == ControlExit.usage)
        #expect(await run(m, "traffic summary --app nothing").exit == ControlExit.notFound)
    }

    @Test func aiInventoryIsReadableAsJsonAndText() async throws {
        let m = try model()
        m.mcpServers = [MCPServer(name: "files", client: "Cursor", command: "npx", arguments: ["-y", "files-mcp"], url: "", environmentKeys: ["TOKEN"], file: "/f")]
        let inventory = try #require(try JSONSerialization.jsonObject(with: Data(await run(m, "ai inventory --json").output.utf8)) as? [String: Any])
        #expect(inventory["schemaVersion"] as? Int == 1 && (inventory["mcpServers"] as? [[String: Any]])?.first?["name"] as? String == "files")
        #expect((await run(m, "ai inventory").output).hasPrefix("Cursor\t"))
    }

    @Test func aWaitingConnectionIsAnsweredLikeInTheAlertWindow() async throws {
        let m = try model()
        #expect(await run(m, "alerts pending --json").output == "[]")
        #expect(await run(m, "alerts answer 00000000 allow").exit == ControlExit.notFound)
        #expect(await run(m, "alerts answer 00000000 maybe").exit != ControlExit.success)
    }
}
