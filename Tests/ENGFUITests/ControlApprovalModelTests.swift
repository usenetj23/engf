import AppKit
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("engfctl asks before it loosens") struct ControlApprovalModelTests {
    final class Person {
        var asked: [ControlQuestion] = [], callers: [[String]] = []
        var answer = ControlAnswer.approved
        var meanwhile: () async -> Void = {}
        var now: TimeInterval = 1_000
        var isThere = true
        var pressesByHand = false
    }

    func model() throws -> (AppModel, Person) {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator(), alertQueue: AlertQueue())
        let person = Person()
        m.bootstrapDefaults()
        m.groups.append(RuleGroup(name: "Blocks"))
        m.groups.append(RuleGroup(name: "Allows"))
        m.isLoaded = true
        m.updateSettings { $0.commandLineMayChange = true }
        m.controlUptime = { person.now }
        m.isScreenAvailable = { person.isThere }
        m.askControlQuestion = { question, caller, mayAct, ending in
            person.asked.append(question); person.callers.append(caller)
            await person.meanwhile()
            if let ended = ending() { return ended }
            return person.answer == .approved && !mayAct(person.pressesByHand) ? .notByHand : person.answer
        }
        return (m, person)
    }

    func add(_ m: AppModel, _ action: RuleAction, _ host: String, name: String, group: String, on: Bool = true) throws -> Rule {
        let id = try #require(m.groups.first { $0.name == group }).id
        return try #require(m.addRule(Rule(name: name, action: action, condition: RuleCondition(server: .host(host)), isEnabled: on, groupID: id)))
    }

    func run(_ m: AppModel, _ line: String, file: String? = nil, from caller: ControlCaller? = nil) async throws -> ControlResponse {
        var request = try #require(ControlRequest(arguments: line.split(separator: " ").map { $0.replacingOccurrences(of: "_", with: " ") }), "\(line)")
        request.payload = file
        return await m.handleControl(request, from: caller)
    }

    @Test func anotherWayToNameAThingIsAskedAboutToo() async throws {
        let (m, person) = try model()
        person.answer = .refused
        m.profiles.append(Profile(name: "Open  One", mode: .silentAllow))
        m.groups[0].name = "My  Blocks"
        m.rules.append(Rule(action: .deny, condition: RuleCondition(server: .host("a.example")), groupID: m.groups[0].id))
        let profile = try #require(m.profiles.last), commands: [ControlRequest] = [
            .init(command: .groupOff, target: "my Blocks"), .init(command: .groupOff, target: String(m.groups[0].id.uuidString.prefix(8))),
            .init(command: .profileUse, target: "Open One"), .init(command: .profileUse, target: profile.id.uuidString.lowercased()),
        ]
        for (index, command) in commands.enumerated() {
            #expect(await !m.handleControl(command).ok)
            #expect(person.asked.count == index + 1, "\(command)")
            person.now += 2_000
        }
        #expect(m.groups[0].isEnabled && m.activeProfileID != profile.id)
    }

    @Test func theWindowSpeaksTheLanguageOfTheApp() async throws {
        let (m, person) = try model()
        let answer = try #require(m.askControlQuestion)
        var languages: [String?] = []
        m.askControlQuestion = { question, caller, mayAct, ending in
            languages.append(Localization.taskLanguage)
            return await answer(question, caller, mayAct, ending)
        }
        person.answer = .refused
        let reply = try await run(m, "lockdown off")
        #expect(person.asked.isEmpty && reply.ok, "nothing to loosen")
        _ = try await run(m, "pause 5m")
        #expect(languages == [nil])
    }

    @Test func engfctlIsNotNamedAsTheApplication() {
        let own = "/Applications/eNGF.app/Contents/MacOS/eNGF"
        let text = ControlQuestionAlert.make(ControlQuestion(change: "x", details: []), caller: [own, "/bin/zsh", "/Applications/Some.app/Contents/Resources/node"],
                                             own: own).informativeText
        #expect(text.contains("engfctl, zsh, Some") && !text.contains("eNGF"))
    }

    @Test func aProgramNamedByItsVersionIsShownByName() {
        func text(_ path: String) -> String {
            ControlQuestionAlert.make(ControlQuestion(change: "x", details: []), caller: [path], own: nil).informativeText
        }
        #expect(text("/Users/x/.local/share/claude/versions/2.1.358").contains("nearest first: claude."))
        #expect(text("/Applications/Some.app/Contents/versions/2.1.358").contains("nearest first: Some."), "an application goes by its own name")
        #expect(text("/tmp/2.1.358").contains("nearest first: 2.1.358."))
    }

    @Test func allowLooksLikeAButtonThatCanBePressed() {
        let alert = ControlQuestionAlert.make(ControlQuestion(change: "x", details: []), caller: [])
        let presenter = ControlQuestionAlert(alert, mayAct: { _ in true }, ending: { nil }) { _ in }
        withExtendedLifetime(presenter) {
            #expect(!alert.buttons[1].hasDestructiveAction && alert.buttons[1].keyEquivalent.isEmpty && !alert.buttons[1].isEnabled)
            #expect(alert.buttons[0].keyEquivalent == "\r")
        }
    }

    @Test func aQuestionInTheBackgroundSaysHowToAllow() throws {
        for details in [[], ["Duration: 1 minute"]] {
            let alert = ControlQuestionAlert.make(ControlQuestion(change: "x", details: details), caller: [])
            var isInFront = true
            let presenter = ControlQuestionAlert(alert, mayAct: { _ in true }, ending: { nil }, isInSight: { false }, isInFront: { isInFront }) { _ in }
            let hint = try #require(alert.accessoryView?.subviews.last as? NSTextField)
            #expect(hint.stringValue == "To continue, first click this window.")
            alert.layout()
            let frame = alert.window.frame
            presenter.look()
            #expect(hint.isHidden, "in front the two seconds or a cover are what Allow waits for")
            isInFront = false
            presenter.look()
            alert.layout()
            #expect(!hint.isHidden && alert.window.frame.size == frame.size, "nothing moves under the pointer")
            isInFront = true
            presenter.look()
            #expect(hint.isHidden)
        }
    }

    @Test func onlyWhatCoversTheAlertItselfCounts() {
        let drawn = StackedWindow(number: 2, owner: 1, layer: 7, frame: CGRect(x: 100, y: 100, width: 410, height: 326))
        let alert = drawn.part(CGRect(x: 175, y: 575, width: 260, height: 176), of: CGRect(x: 100, y: 500, width: 410, height: 326))
        #expect(alert == CGRect(x: 175, y: 175, width: 260, height: 176))
        func isCovered(by frame: CGRect, layer: Int = 8) -> Bool {
            StackedWindow.isPartlyCovered(2, part: alert, in: [StackedWindow(number: 1, owner: 9, layer: layer, frame: frame), drawn])
        }
        #expect(!isCovered(by: CGRect(x: 90, y: 90, width: 60, height: 60)), "over the margin")
        #expect(isCovered(by: CGRect(x: 90, y: 90, width: 120, height: 120)), "over a corner of the alert")
        for more in [0, 10, 40, 74] as [CGFloat] {
            for layer in [7, 8] { #expect(isCovered(by: alert.insetBy(dx: -more, dy: -more), layer: layer), "over all of the alert, \(more) points more") }
        }
        #expect(!isCovered(by: CGRect(x: 0, y: 0, width: 1_512, height: 982)), "a clear window over the whole screen is left to macOS")
    }

    @Test func atTheEdgeOfAScreenEveryWindowOverTheAlertCounts() {
        let drawn = StackedWindow(number: 2, owner: 1, layer: 7, frame: CGRect(x: 100, y: -30, width: 410, height: 326))
        let alert = CGRect(x: 175, y: 45, width: 260, height: 176)
        func isCovered(by frame: CGRect) -> Bool {
            StackedWindow.isPartlyCovered(2, part: alert, isOnOneScreen: false, in: [StackedWindow(number: 1, owner: 9, layer: 23, frame: frame), drawn])
        }
        #expect(isCovered(by: CGRect(x: 0, y: 0, width: 1_512, height: 982)))
        #expect(isCovered(by: drawn.frame))
        #expect(isCovered(by: alert))
        #expect(!isCovered(by: CGRect(x: 0, y: 0, width: 1_512, height: 33)), "the menu bar over the margin")
    }

    private static let failing = ["not_valid!", "settings set nothing", "risky", "pause 5s", "Nobody", "abcdef", "blocklist update"]

    @Test func readingAndTighteningGoOnWhileLooseningAsks() async throws {
        let allow = #"{"action":"allow","host":"a.example"}"#, deny = #"{"action":"deny","host":"d.example"}"#
        let service = try #require(ServiceCatalog.all.first).id
        let cases: [(line: String, file: String?, asks: Bool)] = [
            ("status", nil, false), ("rules list --json", nil, false), ("settings get", nil, false), ("log 5", nil, false), ("backup", nil, false),
            ("block x.example --ttl 5m", nil, false), ("lockdown on", nil, false), ("lockdown off", nil, true),
            ("rules add", deny, false), ("rules add", allow, true), ("rules add", "[\(deny),\(allow)]", true),
            ("rules add", #"{"action":"ask","host":"d.example"}"#, true),
            ("rules enable OffDeny", nil, false), ("rules enable OffAllow", nil, true), ("rules enable OnAllow", nil, false),
            ("rules disable OnDeny", nil, true), ("rules disable OffDeny", nil, false), ("rules delete OnAllow", nil, true),
            ("rules edit OnAllow --action deny", nil, false), ("rules edit OnDeny --action allow", nil, true), ("rules edit OnDeny --name New", nil, false), ("rules edit OnAllow --notes New", nil, false),
            ("rules edit OffAllow --enabled on", nil, true), ("rules edit OffDeny --action allow", nil, true), ("rules edit OnDeny --priority on", nil, false), ("rules edit OnAllow --priority on", nil, true),
            ("rules edit OnDeny", allow, true), ("rules move OnDeny --group Allows", nil, true), ("rules move OnDeny --before OnDeny2", nil, false),
            ("group add New", nil, false), ("group rename Blocks Other", nil, false), ("group delete Blocks", nil, true),
            ("group off Blocks", nil, true), ("group on Blocks", nil, false),
            ("appgroup add New", nil, false), ("appgroup delete Apps", nil, true), ("tag set Apps --tags one", nil, false), ("tag set Apps --tags two", nil, true),
            ("hostgroup add New --entries n.example", nil, false), ("hostgroup set Hosts --entries h.example", nil, false),
            ("hostgroup set Hosts --entries evil.example", nil, true), ("hostgroup set Hosts --entries not_valid!", nil, false), ("hostgroup delete Hosts", nil, true),
            ("portgroup add New --entries 1", nil, false), ("portgroup set Ports --entries 1-65535", nil, true), ("portgroup delete Ports", nil, true),
            ("schedule add New", nil, false), ("schedule set Nights --days mon", nil, true), ("schedule delete Nights", nil, true),
            ("blocklist on Off_List", nil, false), ("blocklist off On_List", nil, true), ("blocklist off Off_List", nil, false), ("blocklist update", nil, false),
            ("service block \(service)", nil, false), ("service unblock \(service)", nil, false),
            ("mode set ask", nil, false), ("mode set deny", nil, false), ("mode set allow", nil, true),
            ("settings set mode deny", nil, false), ("settings set mode allow", nil, true), ("settings set notifications off", nil, true),
            ("settings set lockdown off", nil, true), ("settings set alert-timeout 60", nil, true), ("settings set nothing on", nil, false),
            ("risky keep", nil, false), ("risky revert", nil, false), ("pause 5m", nil, true), ("pause 5s", nil, false), ("resume", nil, false),
            ("profile use Loose", nil, true), ("profile use Nobody", nil, false),
            ("detection set portScan --notify on", nil, false), ("detection set portScan --enabled off", nil, true),
            ("alerts answer abcdef allow", nil, false),
        ]
        for (line, file, asks) in cases {
            let (m, person) = try model()
            for (name, action, on) in [("OnDeny", RuleAction.deny, true), ("OnDeny2", .deny, true), ("OffDeny", .deny, false)] {
                _ = try add(m, action, "\(name.lowercased()).example", name: name, group: "Blocks", on: on)
            }
            _ = try add(m, .allow, "on.example", name: "OnAllow", group: "Allows")
            _ = try add(m, .allow, "off.example", name: "OffAllow", group: "Allows", on: false)
            let apps = m.addAppGroup(name: "Apps", members: [])
            m.setAppGroup(apps.id, category: "", tags: ["one"])
            m.addHostGroup(name: "Hosts", entries: ["h.example"], kind: .group, ports: [])
            m.addPortGroup(name: "Ports", entries: ["443"])
            m.addSchedule(name: "Nights")
            m.blocklists += [Blocklist(name: "On List", source: .imported(path: "a"), entries: []),
                             Blocklist(name: "Off List", source: .imported(path: "b"), isEnabled: false, entries: [])]
            m.profiles.append(Profile(name: "Loose", mode: .silentAllow))
            if line.contains("lockdown off") { m.setLockdown(true) }
            person.answer = .refused
            let before = ControlState(m)
            let response = try await run(m, line, file: file)
            #expect((person.asked.count == 1) == asks, "\(line) \(file ?? ""): \(response.output)")
            guard asks else {
                #expect(response.ok || Self.failing.contains { line.contains($0) }, "\(line): \(response.output)")
                continue
            }
            #expect(!response.ok && response.exit == ControlExit.refused && response.output.contains("refused"), "\(line)")
            #expect(ControlState(m) == before, "\(line) changed something without a yes")
        }
        let listed = cases.map { $0.line.split(separator: " ").map(String.init) }
        for spec in ControlCatalog.specs where spec.access == .change && !["rules import", "appgroup add-app", "appgroup remove-app"].contains(spec.path.joined(separator: " ")) {
            #expect(listed.contains { $0.starts(with: spec.path) }, "\(spec.path)")
        }
    }

    @Test func aYesDoesExactlyWhatWasAsked() async throws {
        let (m, person) = try model()
        let rule = try add(m, .deny, "ads.example", name: "Harmless", group: "Blocks")
        let response = try await run(m, "rules disable Harmless")
        #expect(response.ok && m.rule(id: rule.id)?.isEnabled == false)
        let question = try #require(person.asked.first)
        #expect(question.details.contains { $0.contains("ads.example") }, "what the rule does, not only what it is called: \(question)")
        #expect(try await run(m, "rules add", file: #"{"action":"allow","host":"a.example"}"#).ok)
        #expect(m.rules.contains { $0.action == .allow && $0.condition.server == .host("a.example") })
        #expect(try await run(m, "pause 5m").ok && m.pause != nil)
        #expect(person.asked.count == 3)
    }

    @Test func aChangeInBetweenVoidsTheYes() async throws {
        let (m, person) = try model()
        let rule = try add(m, .deny, "ads.example", name: "One", group: "Blocks")
        person.meanwhile = { m.updateSettings { $0.alertTimeout = 33 } }
        let response = try await run(m, "rules delete One")
        #expect(!response.ok && response.exit == ControlExit.tryLater && response.output.contains("changed while"))
        #expect(m.rule(id: rule.id) != nil)
        person.meanwhile = { if let i = m.rules.firstIndex(where: { $0.id == rule.id }) { m.rules[i].matchCount += 1 } }
        #expect(try await run(m, "rules delete One").ok)
    }

    @Test func leavingAScannerOffForGoodAsksAndWaitsForTheLock() async throws {
        let (m, person) = try model()
        let old = Date().addingTimeInterval(-60)
        m.listScanners([ThreatPattern(kind: .portScan, entity: "203.0.113.7", detail: "4 ports", firstSeen: old, lastSeen: old, occurrences: 4)])
        let rule = try #require(m.scannerRule(for: "203.0.113.7"))
        person.answer = .refused
        for line in ["rules disable \(rule.id)", "rules edit \(rule.id) --name New"] { _ = try await run(m, line); person.now += 3_600 }
        #expect(person.asked.count == 2)
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.setRuleEnabled(rule.id, false)
        m.setScannerBlock(rule.id, .never)
        #expect(m.rule(id: rule.id) == rule)
    }

    @Test func theLockComesFirstAndCountsAfterTheYesToo() async throws {
        let (m, person) = try model()
        _ = try add(m, .deny, "ads.example", name: "One", group: "Blocks")
        m.updateSettings { $0.settingsEditingProtected = true }
        person.meanwhile = { m.lockSettings() }
        let during = try await run(m, "rules delete One")
        #expect(during.exit == ControlExit.refused && during.output.contains("locked") && m.rules.contains { $0.name == "One" })
        #expect(person.asked.count == 1)
        let locked = try await run(m, "group off Blocks")
        #expect(locked.exit == ControlExit.refused && locked.output.contains("locked") && person.asked.count == 1, "nobody is asked while locked")
    }

    @Test func oneQuestionAtATimeAndAPauseAfterANo() async throws {
        let (m, person) = try model()
        var second: ControlResponse?
        person.meanwhile = { second = try? await self.run(m, "mode set allow") }
        person.answer = .refused
        #expect(try await run(m, "pause 5m").exit == ControlExit.refused)
        #expect(second?.exit == ControlExit.tryLater && person.asked.count == 1)
        let early = try await run(m, "pause 5m")
        #expect(early.exit == ControlExit.tryLater && early.output.contains("60 s") && person.asked.count == 1)
        #expect(try await run(m, "lockdown on").ok, "tightening goes on during the pause")
        m.setLockdown(false)
        person.now += 61
        person.meanwhile = {}
        person.answer = .approved
        #expect(try await run(m, "mode set allow").ok && m.mode == .silentAllow)
        #expect(try await run(m, "pause 5m").ok, "a yes ends the pause")
    }

    @Test func noAnswerALockedScreenAndACallerThatLeftAreANo() async throws {
        for (what, exit) in [("time", ControlExit.tryLater), ("screen", ControlExit.tryLater), ("caller", ControlExit.tryLater)] {
            let (m, person) = try model()
            let connected = Flag()
            person.meanwhile = {
                switch what {
                case "time": person.now += 60
                case "screen": person.isThere = false
                default: connected.lower()
                }
            }
            let response = try await run(m, "pause 5m", from: ControlCaller(programs: ["/bin/zsh"], isConnected: { connected.isUp }))
            #expect(!response.ok && response.exit == exit && m.pause == nil, "\(what): \(response.output)")
            #expect(person.callers == [["/bin/zsh"]])
        }
        let (m, person) = try model()
        person.isThere = false
        #expect(try await run(m, "pause 5m").exit == ControlExit.tryLater)
        #expect(person.asked.isEmpty, "nothing is shown on a locked screen")
        m.askControlQuestion = nil
        person.isThere = true
        #expect(try await run(m, "pause 5m").exit == ControlExit.refused && m.pause == nil, "nobody to ask is a no")
    }

    @Test func aPressByAProgramIsNoYes() async throws {
        let (m, person) = try model()
        m.inputGuard.uptime = { 100 }
        m.inputGuard.start { m.settings.ignoreSyntheticInput }
        m.updateSettings { $0.ignoreSyntheticInput = true }
        #expect(try await run(m, "pause 5m").output.contains("real click"))
        #expect(m.pause == nil)
        person.now += 100
        person.meanwhile = { _ = m.inputGuard.admits(sender: 0) }
        #expect(try await run(m, "pause 5m").output.contains("real click") && m.pause == nil)
        person.now += 1_000
        person.pressesByHand = true
        #expect(try await run(m, "pause 5m").ok && m.pause != nil)
    }

    @Test func turnedOffInTheWindowNothingIsAskedAndNoProgramCanTurnItOff() async throws {
        let (m, person) = try model()
        for name in ["commandLineAsksFirst", "command-line-asks-first", "ask-before-engfctl"] {
            #expect(try await run(m, "settings set \(name) off").ok == false)
        }
        #expect(m.settings.commandLineAsksFirst && person.asked.isEmpty)
        m.updateSettingsFromWindow { $0.commandLineAsksFirst = false }
        #expect(try await run(m, "mode set allow").ok && person.asked.isEmpty)
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.updateSettingsFromWindow { $0.commandLineAsksFirst = true }
        #expect(!m.settings.commandLineAsksFirst, "the settings lock guards the switch")
    }

    @Test func callerTextCannotDisguiseTheQuestion() async throws {
        let (m, person) = try model()
        let name = "Fine\u{202E}\n\nThis only tightens" + String(repeating: "x", count: 900)
        let group = m.addGroup(name: name)
        _ = m.addRule(Rule(name: "a\u{2028}b", action: .deny, condition: RuleCondition(server: .host("ads.example")), groupID: group.id))
        _ = await m.handleControl(ControlRequest(command: .groupOff, target: name))
        let question = try #require(person.asked.first)
        for line in question.details {
            #expect(line.count <= 200 && !line.unicodeScalars.contains { CharacterSet.newlines.contains($0) || CharacterSet.controlCharacters.contains($0) })
        }
        #expect(!question.change.contains("tightens"))
        #expect(throws: ControlFailure.self) { try AppModel.controlLines((0..<5_000).map { "\($0)" }) }
        #expect(throws: ControlFailure.self) { try AppModel.controlLines([String(repeating: "x", count: 50_000)]) }
        let alert = ControlQuestionAlert.make(question, caller: ["/bin/zsh", "/tmp/e\u{202E}vil\nname"])
        #expect(alert.informativeText.contains("zsh, e\u{FFFD}vil name"))
        var now: TimeInterval = 0, answers: [ControlAnswer] = [], isByHand = false, ended: ControlAnswer?, isInSight = true
        func ask() -> (NSAlert, ControlQuestionAlert) {
            let alert = ControlQuestionAlert.make(question, caller: [])
            return (alert, ControlQuestionAlert(alert, mayAct: { _ in isByHand }, ending: { ended }, uptime: { now }, isInSight: { isInSight }) { answers.append($0) })
        }
        let (first, presenter) = ask()
        #expect(first.buttons.count == 2 && first.buttons[0].keyEquivalent == "\r")
        #expect(first.buttons[1].keyEquivalent.isEmpty && !first.buttons[1].isEnabled)
        #expect(first.window.identifier == InputGuard.guardedAlert)
        presenter.look()
        now = 1
        presenter.look()
        first.buttons[1].performClick(nil)
        #expect(answers.isEmpty, "too early for anybody to have read it")
        for hide in [{ isInSight = false; presenter.look(); isInSight = true }, { presenter.startAgain() }] {
            now += 5
            presenter.look()
            #expect(first.buttons[1].isEnabled == false || answers.isEmpty)
            now += 5
            presenter.look()
            #expect(first.buttons[1].isEnabled)
            hide()
            presenter.look()
            #expect(!first.buttons[1].isEnabled)
            first.buttons[1].performClick(nil)
        }
        now += 2
        presenter.look()
        isInSight = false
        #expect(first.buttons[1].isEnabled)
        first.buttons[1].performClick(nil)
        #expect(answers.isEmpty && !first.buttons[1].isEnabled, "a press counts only while the question is in sight")
        isInSight = true
        presenter.look()
        now += 2
        presenter.look()
        first.buttons[1].performClick(nil)
        first.buttons[0].performClick(nil)
        #expect(answers == [.notByHand], "the first answer counts")
        isByHand = true
        let (second, yes) = ask()
        yes.look()
        now += 2
        yes.look()
        second.buttons[1].performClick(nil)
        let (third, no) = ask()
        third.buttons[0].performClick(nil)
        ended = .timedOut
        let (_, late) = ask()
        late.look()
        #expect(answers == [.notByHand, .approved, .refused, .timedOut])
        withExtendedLifetime(no) {}
        #expect(ControlQuestionAlert.level < AlertPanelPolicy.level(editingAlert: false), "a question never covers a waiting connection")
    }

    @Test func importAndObjectsNameWhatTheyBring() async throws {
        let (m, person) = try model()
        let (other, _) = try model()
        _ = try add(other, .allow, "evil.example", name: "Fine", group: "Allows")
        person.answer = .refused
        #expect(try await run(m, "rules import", file: String(decoding: other.exportRulesJSON(), as: UTF8.self)).exit == ControlExit.refused)
        #expect(person.asked[0].details.contains { $0.contains("evil.example") } && !m.rules.contains { $0.name == "Fine" })
        #expect(try await run(m, "rules import", file: "nonsense").exit == ControlExit.usage)
        #expect(person.asked.count == 1, "a file that cannot be read is no question")
    }

    @Test func whatOnlyALiveSetupHoldsIsSortedToo() async throws {
        let (m, person) = try model()
        person.answer = .refused
        let service = try #require(ServiceCatalog.all.first).id
        #expect(try await run(m, "service block \(service)").ok && person.asked.isEmpty)
        #expect(try await run(m, "service unblock \(service)").exit == ControlExit.refused && person.asked.count == 1)
        person.now += 100
        let alert = PendingAlert(app: AppIdentity(name: "Curl", path: "/usr/bin/curl", signing: .apple),
                                 endpoint: Endpoint(host: "evil.example", ip: "203.0.113.1", port: 443, transport: .tcp))
        m.enqueueAlert(alert)
        #expect(try await run(m, "alerts answer \(alert.id.uuidString) allow --for forever").exit == ControlExit.refused)
        #expect(person.asked.count == 2 && person.asked[1].details.contains { $0.contains("evil.example") } && m.pendingAlerts.count == 1)
        person.now += 1_000
        #expect(try await run(m, "alerts answer \(alert.id.uuidString) deny").ok && person.asked.count == 2, "a no needs no question")
    }

    @Test func movingARuleToAGroupThatIsOffAsks() async throws {
        let (m, person) = try model()
        let rule = try add(m, .deny, "ads.example", name: "One", group: "Blocks")
        let off = m.addGroup(name: "Off")
        m.setGroupEnabled(off.id, false)
        person.answer = .refused
        #expect(try await run(m, "rules edit One", file: #"{"action":"deny","host":"ads.example","group":"Off"}"#).ok == false)
        #expect(person.asked.count == 1 && m.rule(id: rule.id)?.groupID != off.id)
    }

    private final class Flag: @unchecked Sendable {
        private let lock = NSLock()
        private var up = true
        var isUp: Bool { lock.withLock { up } }
        func lower() { lock.withLock { up = false } }
    }
}
