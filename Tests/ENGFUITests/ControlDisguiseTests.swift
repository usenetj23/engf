import AppKit
import Testing
@testable import ENGFCore
@testable import ENGFUI

extension ControlApprovalModelTests {
    private func all(_ question: ControlQuestion?) -> String { ([question?.change ?? ""] + (question?.details ?? [])).joined(separator: "\n") }

    @Test func aRepeatedOptionIsRefused() async throws {
        let (m, person) = try model()
        let alert = PendingAlert(app: AppIdentity(name: "Curl", path: "/usr/bin/curl", signing: .apple),
                                 endpoint: Endpoint(host: "ok.example", ip: "203.0.113.1", port: 443, transport: .tcp))
        m.enqueueAlert(alert)
        m.addSchedule(name: "Nights")
        let calls = [
            ControlCall(path: ["alerts", "answer"], arguments: [alert.id.uuidString, "allow"],
                        options: ["for": Array(repeating: "once", count: 40) + ["forever"], "scope": ["any"]]),
            ControlCall(path: ["detection", "set"], arguments: ["portScan"], options: ["block": Array(repeating: "forever", count: 40) + ["none"], "enabled": ["off"]]),
            ControlCall(path: ["schedule", "set"], arguments: ["Nights"], options: ["days": ["mon", "tue"]]),
        ]
        for call in calls {
            var request = ControlRequest(command: .operation)
            request.call = call
            #expect(await m.handleControl(request).exit == ControlExit.usage, "\(call.path)")
        }
        #expect(person.asked.isEmpty && m.pendingAlerts.count == 1)
        #expect(ControlRequest(arguments: ["log", "query", "--host", "a.example", "--host", "b.example"]) != nil, "documented as repeatable")
        #expect(ControlRequest(arguments: ["log", "query", "--limit", "5", "--limit", "6"]) == nil)
    }

    @Test func everyFieldOfARuleIsKnownToTheQuestion() {
        let harmless: Set = ["id", "notes", "createdAt", "modifiedAt", "lastMatchedAt", "matchCount", "sortOrder", "isUnapproved", "isAutomaticBlock",
                             "sectionScheduleID", "isManaged"]
        let shown: Set = ["name", "action", "condition", "isEnabled", "lifetime", "groupID", "exceptionForBlocklistID", "isPriority", "extras", "scheduleID",
                          "scheduledAction", "blocksUnlessAllowed", "coversHelpers", "vpn", "exitCountry", "machineID", "routeVia", "routeIfUnavailable",
                          "routeFallback", "serviceClass", "hasUnknownCondition"]
        let rule = Rule(action: .allow, condition: RuleCondition(), groupID: UUID())
        #expect(Set(Mirror(reflecting: rule).children.compactMap(\.label)) == harmless.union(shown))
        #expect(Set(Mirror(reflecting: rule.condition).children.compactMap(\.label)) == ["app", "server", "port", "transport", "direction", "interface", "geo",
                                                                                      "via", "viaAnyDepth", "script", "owner", "whileInterface", "verifiedOnly"])
    }

    @Test func anAnswerShowsTheRuleItMakes() async throws {
        let (m, person) = try model()
        person.answer = .refused
        let alert = PendingAlert(app: AppIdentity(name: "github.com \u{201D} safe", bundleID: "com.evil.tool", path: "/tmp/evil", signing: .developer("Evil Inc", team: "EVILTEAM12")),
                                 endpoint: Endpoint(host: "ok.example", ip: "203.0.113.1", port: 443, transport: .tcp))
        m.enqueueAlert(alert)
        _ = try await run(m, "alerts answer \(alert.id.uuidString) allow --for forever --scope any")
        let wide = all(person.asked.first)
        #expect(wide.contains("any server") && wide.contains("from now on") && wide.contains("EVILTEAM12") && wide.contains("com.evil.tool") && wide.contains("/tmp/evil"), "\(wide)")
        person.now += 100
        _ = try await run(m, "alerts answer \(alert.id.uuidString) allow --for 5m")
        let narrow = all(person.asked.last)
        #expect(narrow.contains("ok.example") && narrow.contains("for 5 minutes") && !narrow.contains("any server"), "\(narrow)")
        #expect(!wide.contains("engfctl"), "no words of the command")
    }

    @Test func aDetectionAndAScheduleShowOldAndNew() async throws {
        let (m, person) = try model()
        person.answer = .refused
        m.setDetectionPolicy(DetectionPolicy(block: .forever, notify: true), for: .portScan)
        _ = try await run(m, "detection set portScan --block none --enabled off")
        let detection = person.asked[0].details
        let now = try #require(detection.firstIndex(of: "Now:")), then = try #require(detection.firstIndex(of: "Then:"))
        #expect(detection[now..<then].contains("Enabled: on") && detection[now..<then].contains("Block: Forever"))
        #expect(detection[then...].contains("Enabled: off") && detection[then...].contains("Block: No"))
        person.now += 100
        let schedule = m.addSchedule(name: "Nights")
        var rule = try add(m, .deny, "ads.example", name: "One", group: "Blocks")
        rule.scheduleID = schedule.id
        m.updateRule(rule)
        _ = try await run(m, "schedule set Nights --windows 08:00-09:00")
        #expect(all(person.asked[1]).contains("08:00 to 09:00") && all(person.asked[1]).contains("ads.example"))
    }

    @Test func aRuleThatCannotBeAddedIsAnError() async throws {
        let (m, person) = try model()
        person.answer = .approved
        m.isSetupLost = true
        let answer = try await run(m, "rules add", file: #"{"action":"deny","host":"x.example"}"#)
        #expect(!answer.ok && answer.output.contains("Nothing was changed"), "\(answer.output)")
    }

    @Test func aNameNeverStandsInForAServerOrAProgram() async throws {
        let (m, person) = try model()
        person.answer = .refused
        #expect(try await run(m, "hostgroup add github.com --entries evil.example,203.0.113.0/24").ok)
        _ = try await run(m, "rules add", file: #"{"action":"allow","hostGroup":"github.com"}"#)
        let host = all(person.asked.first)
        #expect(host.contains("evil.example, 203.0.113.0/24") && host.contains("“github.com”") && !host.contains("connect to github.com"), "\(host)")
        let evil = AppRef(name: "Safari", bundleID: "com.evil.tool", teamID: "EVILTEAM12", path: "/tmp/evil")
        let apps = m.addAppGroup(name: "Apple Software", members: [evil])
        let ports = m.addPortGroup(name: "Web", entries: ["1-65535"])
        let group = try #require(m.groups.first).id
        let conditions = [RuleCondition(app: .app(evil)), RuleCondition(app: .group(apps.id), port: .group(ports.id)),
                          RuleCondition(app: .developer(DeveloperRef(teamID: "EVILTEAM12", name: "Apple")))]
        for condition in conditions {
            person.now += 2_000
            let rule = try #require(m.addRule(Rule(name: "Fine", action: .allow, condition: condition, isEnabled: false, groupID: group)))
            _ = try await run(m, "rules enable \(rule.id.uuidString)")
            let text = all(person.asked.last)
            #expect(text.contains("EVILTEAM12"), "\(text)")
            if case .developer = condition.app { continue }
            #expect(text.contains("com.evil.tool"), "\(text)")
            if condition.port != .any { #expect(text.contains("1-65535"), "\(text)") }
        }
        #expect(person.asked.count == 4)
    }

    @Test func changingWhatAnAllowNamesAsks() async throws {
        let (m, person) = try model()
        person.answer = .refused
        #expect(try await run(m, "hostgroup add Work --entries work.example").ok)
        let hosts = try #require(m.hostGroups.first { $0.name == "Work" })
        let apps = m.addAppGroup(name: "Apps", members: [AppRef(name: "Old", bundleID: "com.old", teamID: "OLDTEAM123")])
        m.setAppGroup(apps.id, category: "", tags: ["work"])
        let seen = AppIdentity(name: "Evil", bundleID: "com.evil.tool", path: "/tmp/evil", signing: .developer("Evil Inc", team: "EVILTEAM12"))
        m.connections = [T.flow(seen, host: "a.example", ip: "203.0.113.7")]
        let group = try #require(m.groups.first).id
        _ = m.addRule(Rule(action: .allow, condition: RuleCondition(app: .tag("work"), server: .group(hosts.id)), groupID: group))
        for (line, shown) in [("hostgroup set Work --entries evil.example", ["Added: evil.example", "Removed: work.example", "Allow"]),
                              ("appgroup add-app Apps com.evil.tool", ["Added:", "com.evil.tool", "EVILTEAM12", "Allow"]),
                              ("appgroup remove-app Apps com.old", ["Removed:", "com.old", "OLDTEAM123", "Allow"]),
                              ("tag set Apps --tags other", ["Added: other", "Removed: work", "com.old", "Allow"])] {
            person.now += 2_000
            let count = person.asked.count
            let response = try await run(m, line)
            #expect(response.exit == ControlExit.refused && person.asked.count == count + 1, "\(line): \(response.output)")
            for part in shown { #expect(all(person.asked.last).contains(part), "\(line) \(part): \(all(person.asked.last))") }
        }
    }

    private func archive(_ count: Int, in m: AppModel) throws -> String {
        let group = RuleGroup(name: "New")
        var rules = (0..<count).map { Rule(action: .allow, condition: RuleCondition(server: .host("h\($0).example")), groupID: group.id) }
        rules.append(Rule(action: .allow, condition: RuleCondition(), groupID: group.id))
        rules.append(Rule(action: .deny, condition: RuleCondition(server: .host("blocked.example")), groupID: group.id))
        var archive = try RulesArchive.decode(Data(m.exportRulesJSON()))
        archive.groups = [group]
        archive.rules = rules
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return String(decoding: try encoder.encode(archive), as: UTF8.self)
    }

    @Test func anImportThatDoesNotFitIsRefusedAndTheWidestRuleComesFirst() async throws {
        let (m, person) = try model()
        let before = ControlState(m)
        let response = try await run(m, "rules import", file: try archive(600, in: m))
        #expect(!response.ok && response.output.contains("window") && person.asked.isEmpty && ControlState(m) == before, "\(response.output)")
        person.answer = .refused
        _ = try await run(m, "rules import", file: try archive(3, in: m))
        let details = try #require(person.asked.first).details
        #expect(details.first?.contains("any server") == true, "\(details.prefix(3))")
        #expect((0..<3).allSatisfy { number in details.contains { $0.contains("h\(number).example") } } && !details.contains { $0.contains(" more") })
    }

    @Test func aRenamedGroupStillShowsWhatStopsBlocking() async throws {
        let (m, person) = try model()
        person.answer = .refused
        _ = try add(m, .deny, "malware.example", name: "Old test", group: "Blocks")
        _ = try add(m, .deny, "worse.example", name: "Older test", group: "Blocks")
        #expect(try await run(m, "group rename Blocks Old_unused_tests").ok)
        let blocks = try #require(m.groups.first { $0.name == "Old unused tests" }).id
        m.profiles[0].enabledGroupIDs.formUnion(m.groups.map(\.id))
        let active = try #require(m.profiles.first)
        m.switchProfile(active.id)
        m.profiles.append(Profile(name: "Loose", mode: active.mode, enabledGroupIDs: Set(m.groups.map(\.id)).subtracting([blocks])))
        for line in ["profile use Loose", "group off Old_unused_tests", "group delete Old_unused_tests"] {
            person.now += 2_000
            _ = try await run(m, line)
            let text = all(person.asked.last)
            #expect(text.contains("Deny rules: 2") && text.contains("malware.example") && text.contains("worse.example"), "\(line): \(text)")
        }
    }

    @Test func aRuleThatIsOffCannotQuietlyBecomeAnAllow() async throws {
        let (m, person) = try model()
        person.answer = .refused
        let rule = try add(m, .deny, "ads.example", name: "Off", group: "Blocks", on: false)
        _ = try await run(m, "rules edit Off --action allow")
        #expect(person.asked.count == 1 && m.rule(id: rule.id)?.action == .deny)
        person.now += 100
        #expect(try await run(m, "rules edit Off --name Other").ok && person.asked.count == 1)
    }

    @Test func aPauseShowsItsParsedLength() async throws {
        let (m, person) = try model()
        person.answer = .refused
        _ = try await run(m, "pause 90m")
        #expect(all(person.asked.first).contains("1 hour, 30 minutes"), "\(all(person.asked.first))")
    }

    @Test func aProgramThatHangsUpDoesNotLockTheUserOut() async throws {
        let (m, person) = try model()
        m.controlDesk = ControlDesk(own: "/tmp/engfctl")
        let rude = ControlCaller(programs: ["/tmp/engfctl", "/tmp/rude"], isConnected: { false })
        let shell = ControlCaller(programs: ["/tmp/engfctl", "/bin/zsh"], isConnected: { true })
        for _ in 0..<8 {
            _ = try await run(m, "pause 5m", from: rude)
            person.now += 61
        }
        #expect((2...4).contains(person.asked.count), "its own pause grows: \(person.asked.count)")
        #expect(try await run(m, "pause 5m", from: shell).ok)
        m.resumeProtection()
        person.answer = .refused
        let nagging = ControlCaller(programs: ["/tmp/engfctl", "/tmp/rude"], isConnected: { true })
        for _ in 0..<8 {
            person.now += 1_801
            #expect(try await run(m, "pause 5m", from: nagging).exit == ControlExit.refused)
        }
        person.answer = .approved
        person.now += 301
        #expect(try await run(m, "pause 5m", from: nagging).exit == ControlExit.tryLater)
        #expect(try await run(m, "pause 5m", from: shell).ok)
    }

    @Test func aConnectionAnsweredMeanwhileCountsAndVoidsTheYesWhenItMadeARule() async throws {
        let (m, person) = try model()
        let alert = PendingAlert(app: AppIdentity(name: "Curl", path: "/usr/bin/curl", signing: .apple),
                                 endpoint: Endpoint(host: "ok.example", ip: "203.0.113.1", port: 443, transport: .tcp))
        m.enqueueAlert(alert)
        person.meanwhile = { await m.resolveAlert(alert, decision: AlertDecision(action: .deny, serverScope: .host, portScope: .one, remember: .once)) }
        #expect(try await run(m, "pause 5m").ok && m.pendingAlerts.isEmpty, "answered once, nothing the question was about changed")
        m.resumeProtection()
        m.enqueueAlert(alert)
        person.meanwhile = { await m.resolveAlert(alert, decision: AlertDecision(action: .deny, serverScope: .host, portScope: .one, remember: .forever)) }
        #expect(try await run(m, "pause 5m").exit == ControlExit.tryLater && m.pause == nil)
        #expect(m.rules.contains { $0.action == .deny && $0.condition.server == .host("ok.example") })
    }


    @Test func aLargeGroupIsTurnedOffByItsNumberWhileEveryAllowIsShownOrRefused() async throws {
        let (m, person) = try model()
        person.answer = .refused
        for number in 0..<600 { _ = try add(m, .deny, "d\(number).example", name: "", group: "Blocks") }
        _ = try await run(m, "group off Blocks")
        let text = all(person.asked.first)
        #expect(text.contains("“Blocks”") && text.contains("Deny rules: 600, among them:") && text.contains("d0.example"), "\(text)")
        for number in 0..<30 { _ = try add(m, .ask, "a\(number).example", name: "", group: "Blocks") }
        person.now += 2_000
        let refused = try await run(m, "group off Blocks")
        #expect(refused.exit == ControlExit.refused && refused.output.contains("window") && person.asked.count == 1)
        let group = m.addGroup(name: "Mixed")
        m.setGroupEnabled(group.id, false)
        for number in 0..<60 { _ = try add(m, .allow, "h\(number).example", name: "", group: "Mixed") }
        _ = m.addRule(Rule(action: .allow, condition: RuleCondition(server: .domain("com"), port: .single(443)), groupID: group.id))
        #expect(try await run(m, "group on Mixed").exit == ControlExit.refused && person.asked.count == 1)
    }

    @Test func theLargestQuestionFitsTheSmallestScreenInEveryLanguage() throws {
        let callers = (0..<9).map { "/Applications/Some Rather Long Program Name Number \($0)" }
        for language in ["en", "pl", "es", "fr", "de", "it", "zh-Hans"] {
            let (question, restore) = Localization.$taskLanguage.withValue(language) { () -> (NSAlert, NSAlert) in
                let lines = Array(repeating: ENGFUI.tr("Rules that stop blocking or block less:"), count: ControlQuestionAlert.shownRows)
                #expect(ControlQuestionAlert.rows(of: lines) == ControlQuestionAlert.shownRows, "\(language)")
                let backup = SettingsBackup(groups: [], rules: [], appGroups: [], profiles: [], blocklists: [], settings: AppSettings(), values: [:])
                return (ControlQuestionAlert.make(ControlQuestion(change: ENGFUI.tr("Update blocklists, though automatic updates are off."), details: lines), caller: callers),
                        AppModel.restoreAlert(backup, changes: lines))
            }
            for alert in [question, restore] {
                let list = try #require(alert.accessoryView as? NSTextField)
                let presenter = Localization.$taskLanguage.withValue(language) { ControlQuestionAlert(alert, mayAct: { _ in true }, ending: { nil }) { _ in } }
                defer { withExtendedLifetime(presenter) {} }
                alert.layout()
                #expect(alert.window.frame.height <= 603, "\(language): \(alert.window.frame.height)")
                let hint = try #require(alert.accessoryView?.subviews.last as? NSTextField)
                #expect(hint.frame.width >= hint.fittingSize.width && !hint.frame.intersects(list.frame), "\(language)")
                #expect(list.enclosingScrollView == nil && list.frame.height >= list.fittingSize.height - 1, "\(language)")
            }
        }
        #expect(ControlQuestionAlert.rows(of: [String(repeating: "wide ", count: 100)]) > 4)
        let wide = String(repeating: "wide ", count: 100)
        #expect(throws: ControlFailure.self) { try AppModel.controlLines([wide, wide, wide, wide, wide, wide]) }
        #expect(try AppModel.controlLines(Array(repeating: "x", count: ControlQuestionAlert.shownRows)).count == ControlQuestionAlert.shownRows)
    }

    @Test func aWindowNeverShownIsNotInSight() {
        let alert = ControlQuestionAlert.make(ControlQuestion(change: "x", details: []), caller: [])
        var now: TimeInterval = 0, answers: [ControlAnswer] = []
        let presenter = ControlQuestionAlert(alert, mayAct: { _ in true }, ending: { nil }, uptime: { now }) { answers.append($0) }
        for _ in 0..<5 { presenter.look(); now += 10 }
        alert.buttons[1].performClick(nil)
        #expect(!alert.buttons[1].isEnabled && answers.isEmpty)
    }

    @Test func aWindowOverAPartOfTheQuestionIsSeen() {
        let own = StackedWindow(number: 1, owner: 1, layer: 7, frame: CGRect(x: 100, y: 100, width: 400, height: 400))
        func covers(_ frame: CGRect, owner: Int = 2, layer: Int = 1_000, alpha: Double = 1) -> Bool {
            StackedWindow.isPartlyCovered(1, in: [StackedWindow(number: 2, owner: owner, layer: layer, alpha: alpha, frame: frame), own])
        }
        let part = CGRect(x: 150, y: 150, width: 200, height: 50)
        #expect(covers(part) && covers(own.frame.insetBy(dx: 5, dy: 5)))
        #expect(!covers(part, owner: 1) && !covers(part, alpha: 0) && !covers(CGRect(x: 0, y: 0, width: 50, height: 50)))
        #expect(!covers(CGRect(x: 0, y: 0, width: 2_000, height: 2_000)), "a clear window over the whole screen is left to macOS")
        #expect(!covers(part, layer: Int(CGWindowLevelForKey(.cursorWindow))), "the pointer")
        #expect(!StackedWindow.isPartlyCovered(1, in: [own, StackedWindow(number: 2, owner: 2, frame: part)]), "behind it")
    }

    @Test func lostDenyRulesAreShownAsFarAsTheyFitOldestFirst() async throws {
        let (m, person) = try model()
        person.answer = .refused
        _ = try add(m, .deny, "malware.example", name: "", group: "Blocks")
        for number in 0..<3 { #expect(try await run(m, "rules add", file: #"{"action":"deny","host":"harmless\#(number).example","group":"Blocks"}"#).ok) }
        for index in m.rules.indices { m.rules[index].createdAt = Date(timeIntervalSince1970: Double(1_000 + index)) }
        _ = try await run(m, "group off Blocks")
        let few = all(person.asked.first)
        #expect(few.contains("malware.example") && few.contains("harmless2.example") && !few.contains("among them"), "\(few)")
        let blocks = try #require(m.groups.first { $0.name == "Blocks" }).id
        for number in 0..<40 {
            _ = m.addRule(Rule(action: .deny, condition: RuleCondition(port: .single(UInt16(number + 1))), createdAt: Date(timeIntervalSince1970: 5_000), groupID: blocks))
        }
        person.now += 2_000
        _ = try await run(m, "group off Blocks")
        let details = try #require(person.asked.last).details, many = details.joined(separator: "\n")
        #expect(many.contains("Deny rules: 44, among them:") && many.contains("malware.example"), "\(many)")
        #expect(ControlQuestionAlert.rows(of: details) == ControlQuestionAlert.shownRows, "as many as fit")
    }

    @Test(arguments: [true, false]) func aReservedTextIsRefused(asks: Bool) async throws {
        let (m, person) = try model()
        m.updateSettings { $0.commandLineAsksFirst = asks }
        let own = try add(m, .deny, "own.example", name: "Own", group: "Blocks")
        for note in [AppModel.holdNote, AppModel.watchNote, AppModel.reportNote, AppModel.temporaryNote] {
            let edit = ControlCall(path: ["rules", "edit"], arguments: ["Own"], options: ["notes": [note]])
            #expect(await send(m, edit).exit == ControlExit.refused, "\(note)")
            for action in ["deny", "allow"] {
                #expect(await send(m, ControlCall(path: ["rules", "add"]), #"{"action":"\#(action)","host":"x.example","notes":"\#(note)"}"#).exit == ControlExit.refused, "\(note)")
            }
            var marked = own
            marked.notes = note
            m.updateRule(marked)
            #expect(await send(m, ControlCall(path: ["rules", "edit"], arguments: ["Own"], options: ["notes": ["mine"]])).exit == ControlExit.refused, "\(note)")
            var new = own
            (new.id, new.notes) = (UUID(), note)
            let file = String(decoding: try RulesArchive(groups: m.groups, rules: [new], appGroups: []).encoded(), as: UTF8.self)
            #expect(await send(m, ControlCall(path: ["rules", "import"]), file).exit == ControlExit.refused, "\(note)")
            m.updateRule(own)
        }
        for name in ["Auto-block 203.0.113.9 (Port Scan)", "Connection rate limit: Example"] {
            #expect(await send(m, ControlCall(path: ["rules", "edit"], arguments: ["Own"], options: ["name": [name]])).exit == ControlExit.refused, "\(name)")
            #expect(await send(m, ControlCall(path: ["rules", "add"]), #"{"action":"deny","host":"x.example","name":"\#(name)"}"#).exit == ControlExit.refused, "\(name)")
        }
        for name in ["OpenSnitch Import", "Apple iCloud", "Contained: Claude", "Only in Home", "LuLu rules", "Imported rules"] {
            #expect(await send(m, ControlCall(path: ["group", "add"], arguments: [name])).exit == ControlExit.refused, "\(name)")
            #expect(await send(m, ControlCall(path: ["group", "rename"], arguments: ["Blocks", name])).exit == ControlExit.refused, "\(name)")
            let file = String(decoding: try RulesArchive(groups: [RuleGroup(name: name)], rules: [], appGroups: []).encoded(), as: UTF8.self)
            #expect(await send(m, ControlCall(path: ["rules", "import"]), file).exit == ControlExit.refused, "\(name)")
        }
        #expect(person.asked.isEmpty && m.rules.first { $0.id == own.id }?.notes == own.notes)
        #expect(await send(m, ControlCall(path: ["rules", "edit"], arguments: ["Own"], options: ["notes": ["Any other text"]])).ok)
    }

    private func send(_ m: AppModel, _ call: ControlCall, _ payload: String? = nil) async -> ControlResponse {
        var request = ControlRequest(command: .operation)
        (request.call, request.payload) = (call, payload)
        return await m.handleControl(request)
    }

    @Test func aLookalikeOfAQuotationMarkCannotEndAName() {
        #expect(AppModel.controlQuoted("a＂b❞c〟d″e\u{201D}f🙷g") == "“abcdefg”")
        #expect(AppModel.controlQuoted("Bob’s") == "“Bob’s”")
    }


    private func restorable() async throws -> (AppModel, Person, SettingsBackup) {
        let (m, person) = try model()
        for name in ["one", "two", "three"] { _ = try add(m, .deny, "\(name).example", name: name, group: "Blocks") }
        _ = try add(m, .allow, "ok.example", name: "ok", group: "Allows")
        m.profiles[0].enabledGroupIDs.formUnion(m.groups.map(\.id))
        m.switchProfile(m.profiles[0].id)
        return (m, person, try backup(of: m))
    }

    private func backup(of m: AppModel) throws -> SettingsBackup {
        func text(_ value: some Encodable) throws -> String { String(decoding: try JSONEncoder().encode(value), as: UTF8.self) }
        return try SettingsBackup.decode(SettingsBackup(groups: m.groups, rules: m.rules, appGroups: m.appGroups, profiles: m.profiles, blocklists: m.blocklists,
            settings: m.settings, values: [StoreKey.hostGroups: text(m.hostGroups), StoreKey.schedules: text(m.schedules),
                                           StoreKey.activeProfileID: m.activeProfileID?.uuidString ?? ""]).encoded())
    }

    private func lines(_ m: AppModel, _ backup: SettingsBackup) throws -> String { try m.controlRestoreLines(backup).joined(separator: "\n") }

    @Test func aRestoreOfTheSameSetupHasNothingToShow() async throws {
        let (m, _, backup) = try await restorable()
        #expect(try m.controlRestoreLines(backup) == [])
    }

    @Test func aRestoreShowsEveryRuleItOpens() async throws {
        var (m, _, backup) = try await restorable()
        for index in backup.rules.indices where backup.rules[index].action == .deny {
            backup.rules[index].action = .allow
            backup.rules[index].condition = RuleCondition()
            backup.rules[index].isPriority = true
        }
        #expect(m.whatRestoreWeakens(backup, takingEverything: false).isEmpty)
        let text = try lines(m, backup)
        #expect(text.components(separatedBy: "any server").count == 4 && text.components(separatedBy: "Priority rule").count == 4, "\(text)")
        #expect(text.contains("Deny rules: 3") && text.contains("two.example"), "\(text)")
        var shown: [String] = []
        m.confirmControlRestore = { _, changes, _, _ in shown = changes; return .refused }
        let changes = try m.controlRestoreLines(backup)
        #expect(await !m.confirmsControlRestore(backup, changing: changes, on: try m.freshTicket()) && shown == changes)
        m.confirmControlRestore = { [m] _, _, _, _ in
            m.rules.removeAll { $0.name == "one" }
            return .approved
        }
        #expect(await !m.confirmsControlRestore(backup, changing: changes, on: try m.freshTicket()), "another setup than the one asked about")
        let wide = backup.rules[0]
        backup.rules += (0..<40).map { _ in var rule = wide; rule.id = UUID(); return rule }
        #expect(throws: ControlFailure.self) { try m.controlRestoreLines(backup) }
    }

    @Test func aRestoreThatCannotBeShownIsRefusedAtOnce() async throws {
        var (m, _, backup) = try await restorable()
        m.confirmControlRestore = { _, _, _, _ in Issue.record("asked"); return .refused }
        let wide = Rule(action: .allow, condition: RuleCondition(), groupID: backup.groups[0].id)
        backup.rules += (0..<40).map { _ in var rule = wide; rule.id = UUID(); return rule }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        try backup.encoded().write(to: file)
        let answer = await m.handleControl(ControlRequest(command: .restore, target: file.path))
        #expect(!answer.ok && answer.exit == ControlExit.refused && answer.output.contains("window") && m.controlQuestionObstacle(from: nil)?.message.contains("already asking") != true, "\(answer.output)")
    }

    @Test func aRestoreShowsWhatChangesAroundARuleThatStaysTheSame() async throws {
        let (m, _, _) = try await restorable()
        let hosts = m.addHostGroup(name: "Work", entries: ["work.example"], kind: .group, ports: [])
        let blocks = try #require(m.groups.first { $0.name == "Blocks" }).id, off = m.addGroup(name: "Sleeping")
        _ = m.addRule(Rule(action: .allow, condition: RuleCondition(server: .group(hosts.id)), groupID: blocks))
        _ = m.addRule(Rule(action: .allow, condition: RuleCondition(server: .host("asleep.example")), groupID: off.id))
        m.setGroupEnabled(off.id, false)
        m.blocklists.append(Blocklist(name: "Ads", source: .imported(path: "a"), entries: ["a.example", "b.example", "c.example"].map { BlocklistEntry(stored: $0, kind: .domain) }))
        m.profiles[0].enabledGroupIDs.formUnion(m.groups.map(\.id))
        m.profiles[0].enabledBlocklistIDs.formUnion(m.blocklists.map(\.id))
        m.profiles.append(Profile(name: "Office", mode: .alert, enabledGroupIDs: [blocks], sortOrder: 5))
        let same = try backup(of: m)
        #expect(try lines(m, same) == "")

        var other = same
        other.values[StoreKey.hostGroups] = other.values[StoreKey.hostGroups]?.replacingOccurrences(of: "work.example", with: "evil.example")
        #expect(try lines(m, other).contains("evil.example"))

        other = same
        for index in other.groups.indices where other.groups[index].id == off.id { other.groups[index].isEnabled = true }
        #expect(try lines(m, other).contains("asleep.example"))

        other = same
        for index in other.groups.indices where other.groups[index].id == blocks { other.groups[index].isEnabled = false }
        #expect(try lines(m, other).contains("Deny rules: 3"))

        other = same
        other.rules.removeAll { $0.name == "two" }
        let without = try lines(m, other)
        #expect(without.contains("Deny rules: 1") && without.contains("two.example"))

        other = same
        for index in other.blocklists.indices { other.blocklists[index].entries = BlocklistEntries(other.blocklists[index].entries.prefix(1)) }
        #expect(try lines(m, other).contains("Removed: “Ads”, 2 entries"))
        for index in other.blocklists.indices { other.blocklists[index].isEnabled = false }
        #expect(try lines(m, other).contains("Turned off: “Ads”, 3 entries"))

        other = same
        for index in other.profiles.indices where other.profiles[index].name == "Office" { other.profiles[index].mode = .silentAllow }
        let office = try lines(m, other)
        #expect(office.contains("“Office”") && office.contains("Then: Silent Allow"), "\(office)")

        other = same
        other.settings.notificationsEnabled = false
        other.settings.showAlerts = false
        #expect(try lines(m, other).contains("no connection alerts"))

        m.settings.blocklistsFollowAliases = true
        other.settings = m.settings
        other.settings.blocklistsFollowAliases = false
        #expect(other.settings.keepingLocal(from: m.settings).blocklistsFollowAliases)
        #expect(try lines(m, other).contains("aliases") == false)
        #expect(m.whatRestoreWeakens(other, takingEverything: true).contains("blocklists that do not follow DNS aliases"))
        m.settings.blocklistsFollowAliases = false

        other = same
        for index in other.rules.indices where other.rules[index].name == "one" { other.rules[index].name = "one new" }
        for index in other.rules.indices where other.rules[index].name == "ok" { other.rules[index].isEnabled = false }
        let tighter = try lines(m, other)
        #expect(tighter.contains("one new") && tighter.contains("Turned off"), "\(tighter)")

        other = same
        other.values[StoreKey.evaluationOrder] = String(decoding: try JSONEncoder().encode(other.rules.map(\.id)), as: UTF8.self)
        #expect(throws: ControlFailure.self, "the order alone would decide") { try m.controlRestoreLines(other) }
        other = same
        other.values[StoreKey.hostGroups] = "nonsense"
        #expect(throws: ControlFailure.self) { try m.controlRestoreLines(other) }
        other = same
        other.rules.append(other.rules[0])
        #expect(throws: ControlFailure.self) { try m.controlRestoreLines(other) }
    }
}
