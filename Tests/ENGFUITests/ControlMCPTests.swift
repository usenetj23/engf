import AppKit
import Testing
@testable import ENGFCore
@testable import ENGFUI

extension ControlApprovalModelTests {
    private func aiModel() throws -> (AppModel, Person) {
        let (m, person) = try model()
        m.updateSettings { $0.commandLineMayChange = false; $0.aiAppsMayAsk = true }
        person.pressesByHand = true
        return (m, person)
    }

    private func payload(_ rules: String) -> ControlRequest { .mcp("rules add", payload: rules) }

    @Test func offByDefaultNothingIsAnswered() async throws {
        let (m, person) = try model()
        #expect(!AppSettings().aiAppsMayAsk)
        m.updateSettings { $0.commandLineEnabled = true }
        for request in [ControlRequest.mcp("status"), .mcp("rules list"), .mcp("log query"), .mcpBlock("ads.example", seconds: 3_600), .mcp("pause", ["5m"])] {
            let answer = await m.handleControl(request)
            #expect(answer.exit == ControlExit.refused && answer.output.contains("AI apps"), "\(answer.output)")
        }
        #expect(person.asked.isEmpty)
        for name in ["aiAppsMayAsk", "ai-apps-may-ask", "ai-apps"] { #expect(try await run(m, "settings set \(name) on").ok == false) }
        #expect(!m.settings.aiAppsMayAsk)
    }

    @Test func readingNeedsOnlyItsOwnSwitch() async throws {
        let (m, person) = try aiModel()
        for request in [ControlRequest.mcp("status"), .mcp("rules list"), .mcp("group list"), .mcp("blocklist list"), .mcp("log query", options: ["limit": ["5"]]),
                        .mcp("alerts list"), .mcp("incident list"), .mcp("traffic summary")] {
            let answer = await m.handleControl(request)
            #expect(answer.ok, "\(request.call?.path ?? []): \(answer.output)")
            #expect(try JSONSerialization.jsonObject(with: Data(answer.output.utf8)) is NSObject)
        }
        #expect(person.asked.isEmpty)
        #expect(try await run(m, "log query").exit == ControlExit.refused, "plain engfctl may not read the history")
        #expect(try await run(m, "rules add", file: "[]").exit == ControlExit.refused)
    }

    @Test func everyChangeWaitsForAYesAlsoOneThatTightens() async throws {
        let (m, person) = try aiModel()
        m.updateSettings { $0.commandLineAsksFirst = false }
        let deny = try add(m, .deny, "a.example", name: "Deny", group: "Blocks"), off = try add(m, .deny, "b.example", name: "Off", group: "Blocks", on: false)
        let requests = [ControlRequest.mcpBlock("ads.example", seconds: 3_600), payload(#"[{"action":"deny","host":"c.example"}]"#), .mcp("rules enable", [off.id.uuidString]),
                        .mcp("rules disable", [deny.id.uuidString]), .mcp("rules delete", [deny.id.uuidString])]
        let before = m.rules
        person.answer = .refused
        for (index, request) in requests.enumerated() {
            person.now += 4_000
            #expect(await m.handleControl(request).exit == ControlExit.refused)
            #expect(person.asked.count == index + 1 && person.asked.last?.origin == .aiApp)
        }
        #expect(m.rules == before)
        let texts = person.asked.map { ([$0.change] + $0.details).joined(separator: "\n") }
        #expect(texts[0].contains("ads.example") && texts[0].contains("for 1 hour"), "\(texts[0])")
        #expect(texts[1].contains("c.example") && texts[1].contains("Deny"), "\(texts[1])")
        #expect(texts[2].contains("b.example") && texts[3].contains("a.example") && texts[4].contains("a.example"))
        person.answer = .approved
        for request in requests {
            person.now += 4_000
            let answer = await m.handleControl(request)
            #expect(answer.ok, "\(answer.output)")
        }
        #expect(person.asked.count == 2 * requests.count)
        #expect(m.rules.contains { $0.condition.server == .host("c.example") } && m.rule(id: off.id)?.isEnabled == true && m.rule(id: deny.id) == nil)
        #expect(m.rules.contains { $0.isAutomaticBlock == true })
    }

    @Test func aRuleThatOnlyBlocksDoesNotHideAnother() async throws {
        let (m, person) = try aiModel()
        person.answer = .refused
        _ = await m.handleControl(payload(#"[{"action":"deny","host":"c.example"},{"action":"allow","host":"d.example"}]"#))
        let text = try #require(person.asked.first).details.joined(separator: "\n")
        #expect(text.contains("c.example") && text.contains("d.example"))
        person.now += 4_000
        let many = (0..<20).map { #"{"action":"deny","host":"h\#($0).example"}"# }.joined(separator: ",")
        let answer = await m.handleControl(payload("[\(many)]"))
        #expect(answer.exit == ControlExit.refused && answer.output.contains("window") && person.asked.count == 1, "what does not fit is not asked")
    }

    @Test func onlyARealClickIsAYes() async throws {
        let (m, person) = try aiModel()
        #expect(!m.settings.ignoreSyntheticInput)
        person.meanwhile = { _ = m.inputGuard.admits(sender: 0) }
        person.pressesByHand = false
        let answer = await m.handleControl(.mcpBlock("ads.example", seconds: 3_600))
        #expect(answer.output.contains("real click") && !m.rules.contains { $0.isAutomaticBlock == true })
    }

    @Test func nothingElseIsReachable() async throws {
        let (m, person) = try aiModel()
        m.updateSettings { $0.commandLineMayChange = true }
        for request in [ControlRequest.mcp("alerts answer", ["abcdef", "allow"]), .mcp("pause", ["5m"]), .mcp("mode set", ["allow"]), .mcp("lockdown", ["off"]), .mcp("settings get"),
                        .mcp("rules import", payload: "{}"), ControlRequest(command: .mcp, target: "x", value: "y"), .mcpBlock("ads.example", seconds: 1)] {
            #expect(await m.handleControl(request).exit == ControlExit.usage, "\(request)")
        }
        #expect(await m.handleControl(.mcp("rules list", options: ["colour": ["red"]])).exit == ControlExit.usage)
        #expect(person.asked.isEmpty && m.pause == nil)
    }

    @Test func theLockAndTheSwitchHoldWhileTheQuestionIsOpen() async throws {
        let (m, person) = try aiModel()
        person.meanwhile = { m.updateSettings { $0.aiAppsMayAsk = false } }
        #expect(await m.handleControl(.mcpBlock("ads.example", seconds: 3_600)).ok == false)
        m.updateSettings { $0.aiAppsMayAsk = true; $0.settingsEditingProtected = true }
        m.lockSettings()
        person.now += 4_000
        let locked = await m.handleControl(.mcpBlock("ads.example", seconds: 3_600))
        #expect(locked.exit == ControlExit.refused && locked.output.contains("locked") && person.asked.count == 1)
        #expect(await m.handleControl(.mcp("status")).ok)
        #expect(!m.rules.contains { $0.isAutomaticBlock == true })
    }

    @Test func aChangeOfNothingIsNoQuestion() async throws {
        let (m, person) = try aiModel()
        let rule = try add(m, .deny, "a.example", name: "Deny", group: "Blocks")
        #expect(await m.handleControl(.mcp("rules enable", [rule.id.uuidString])).output.contains("already on"))
        #expect(await m.handleControl(.mcp("rules delete", [UUID().uuidString])).exit == ControlExit.notFound)
        #expect(person.asked.isEmpty)
    }

    @Test func theQuestionNamesMCPAndFitsInEveryLanguage() throws {
        for language in ["en", "pl", "es", "fr", "de", "it", "zh-Hans"] {
            let alert = Localization.$taskLanguage.withValue(language) {
                let lines = Array(repeating: ENGFUI.tr("Rules that stop blocking or block less:"), count: ControlQuestionAlert.shownRows)
                return ControlQuestionAlert.make(ControlQuestion(change: ENGFUI.tr("Block a server."), details: lines, origin: .aiApp),
                                                 caller: (0..<9).map { "/Applications/Some Rather Long Program Name Number \($0)" })
            }
            #expect(alert.messageText.contains("MCP"), "\(language)")
            alert.layout()
            #expect(alert.window.frame.height <= 603, "\(language): \(alert.window.frame.height)")
        }
    }

    @Test func aClickIntoTheWindowIsNoPressOfAllow() throws {
        typealias Event = ControlPress.Event
        func press(_ noted: [Event], _ current: Event?, twice: Bool = false) throws -> [ControlAnswer] {
            var now: TimeInterval = 100, answers: [ControlAnswer] = []
            let alert = ControlQuestionAlert.make(ControlQuestion(change: "x", details: [], origin: .aiApp), caller: [])
            let question = ControlQuestionAlert(alert, mayAct: { $0 }, ending: { nil }, uptime: { now }, isInSight: { true }, currentEvent: { current }) { answers.append($0) }
            question.look()
            noted.forEach(question.note)
            now = 110
            question.look()
            alert.buttons[1].performClick(nil)
            return answers
        }
        func event(_ kind: Event.Kind, _ time: TimeInterval, hardware: Bool = true, on: Bool = true) -> Event { Event(kind: kind, time: time, isHardware: hardware, isOnButton: on) }
        #expect(try press([event(.down, 105)], event(.up, 105.1)) == [.approved])
        let tabbed = [event(.tab, 104, on: false), event(.focus, 104.001)]
        #expect(try press(tabbed, event(.space, 105)) == [.approved], "the keyboard goes on working")
        let refused: [([Event], Event?)] = [
            ([event(.down, 100.5, on: false)], event(.up, 100.6, on: false)), ([event(.down, 100.5)], event(.up, 100.6)),
            ([event(.down, 105, on: false)], event(.up, 105.1, on: false)), ([event(.down, 105, on: false)], event(.up, 105.1)),
            ([event(.down, 105)], event(.up, 105.1, on: false)), ([event(.down, 105)], event(.down, 105)), ([], event(.up, 105.1)), ([], nil),
            ([event(.down, 105, hardware: false)], event(.up, 105.1)), ([event(.down, 105)], event(.up, 105.1, hardware: false)),
            (tabbed, event(.space, 105, on: false)), (tabbed, event(.space, 101)), (tabbed, event(.space, 105, hardware: false)), ([], event(.other, 105)),
            ([], event(.space, 105)), ([event(.focus, 104)], event(.space, 105)), ([event(.tab, 104, hardware: false), event(.focus, 104.001)], event(.space, 105)),
            (tabbed + [event(.focus, 104.5, on: false), event(.focus, 104.6)], event(.space, 105)),
        ]
        for (noted, current) in refused { #expect(try press(noted, current) == [.notByHand], "\(noted) \(String(describing: current))") }
        let once = ControlPress()
        tabbed.forEach(once.note)
        #expect(once.judge(event(.space, 105), armedAt: 102) == .byHand && once.judge(event(.space, 105), armedAt: 102) == .used)
        #expect(once.judge(nil, armedAt: 102) == .other)
    }

    @Test func theEventIsReadFromTheButton() throws {
        let alert = ControlQuestionAlert.make(ControlQuestion(change: "x", details: []), caller: [])
        alert.layout()
        let button = alert.buttons[1], window = try #require(button.window)
        window.alphaValue = 0
        window.orderBack(nil)
        defer { window.orderOut(nil) }
        func mouse(_ type: NSEvent.EventType, _ point: NSPoint) throws -> ControlPress.Event {
            ControlPress.Event(try #require(NSEvent.mouseEvent(with: type, location: point, modifierFlags: [], timestamp: 5, windowNumber: window.windowNumber, context: nil,
                                                               eventNumber: 1, clickCount: 1, pressure: 1)), on: button)
        }
        let middle = button.convert(NSPoint(x: button.bounds.midX, y: button.bounds.midY), to: nil)
        let down = try mouse(.leftMouseDown, middle), away = try mouse(.leftMouseUp, NSPoint(x: 1, y: 1))
        #expect(down.kind == .down && down.time == 5)
        #expect(down.isOnButton)
        #expect(!down.isHardware, "made by this process")
        #expect(away.kind == .up && !away.isOnButton)
        func key(_ text: String, repeats: Bool = false) throws -> ControlPress.Event {
            ControlPress.Event(try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 5, windowNumber: window.windowNumber, context: nil,
                                                             characters: text, charactersIgnoringModifiers: text, isARepeat: repeats, keyCode: 49)), on: button)
        }
        button.isEnabled = true
        window.makeFirstResponder(alert.buttons[0])
        #expect(try key(" ").isOnButton == false)
        window.makeFirstResponder(button)
        #expect(try key(" ").kind == .space && key(" ").isOnButton && key("x").kind == .other && key(" ", repeats: true).kind == .other)
        #expect(try key("\t").kind == .tab && key("\u{19}").kind == .tab, "also backwards")
    }

    @Test func theWindowTellsWhereTheFocusIsAndThatItMoved() throws {
        var now: TimeInterval = 100, answers: [ControlAnswer] = []
        func make() -> (NSAlert, ControlQuestionAlert) {
            now = 100
            let alert = ControlQuestionAlert.make(ControlQuestion(change: "x", details: [], origin: .aiApp), caller: [])
            alert.layout()
            let space = ControlPress.Event(kind: .space, time: 111, isHardware: true, isOnButton: true)
            let question = ControlQuestionAlert(alert, mayAct: { $0 }, ending: { nil }, uptime: { now }, isInSight: { true }, currentEvent: { space }) { answers.append($0) }
            question.look()
            now = 110
            question.look()
            #expect(alert.buttons[1].isEnabled)
            return (alert, question)
        }
        let tab = ControlPress.Event(kind: .tab, time: 110, isHardware: true, isOnButton: false)
        for isTab in [true, false] {
            let (alert, question) = make()
            if isTab { question.note(tab) }
            alert.window.makeFirstResponder(alert.buttons[1])
            alert.buttons[1].performClick(nil)
            withExtendedLifetime(question) {}
        }
        #expect(answers == [.approved, .notByHand])
        for change in [NSWindow.didMoveNotification, NSWindow.didResizeNotification] {
            let (alert, question) = make()
            question.watch()
            NotificationCenter.default.post(name: change, object: alert.window)
            #expect(alert.buttons[1].isEnabled, "drawn anew around a press, and nothing moved")
            var frame = alert.window.frame
            if change == NSWindow.didMoveNotification { frame.origin.x += 40 } else { frame.size.height += 40 }
            alert.window.setFrame(frame, display: false)
            NotificationCenter.default.post(name: change, object: alert.window)
            #expect(!alert.buttons[1].isEnabled)
            now = 111
            question.look()
            #expect(!alert.buttons[1].isEnabled)
            now = 113
            question.look()
            #expect(alert.buttons[1].isEnabled)
            question.unwatch()
        }
    }

    @Test func hangingUpIsAnsweredWithALongerPauseEachTime() async throws {
        let (m, person) = try aiModel()
        m.controlDesk = ControlDesk(own: "/tmp/engfctl")
        final class Line: @unchecked Sendable { var isUp = true }
        for programs in [["/tmp/engfctl", "/tmp/assistant"], ["/tmp/engfctl", "/bin/zsh"]] {
            person.now += 10_000
            let count = person.asked.count
            for _ in 0..<20 {
                let line = Line()
                person.meanwhile = { person.now += 59; line.isUp = false }
                #expect(await m.handleControl(.mcpBlock("ads.example", seconds: 3_600), from: ControlCaller(programs: programs, isConnected: { line.isUp })).ok == false)
                person.now += 61
            }
            #expect((3...9).contains(person.asked.count - count), "\(programs): \(person.asked.count - count)")
        }
    }

    @Test func theAppItselfKeepsTheLimitsAndAsksItsPauseFirst() async throws {
        let (m, person) = try aiModel()
        let one = #"{"action":"deny","host":"a.example"}"#
        for rules in ["", "{}", "[]", one, "[1]", "[\(Array(repeating: one, count: 21).joined(separator: ","))]", "[{\"notes\":\"\(String(repeating: "x", count: 33_000))\"}]"] {
            #expect(await m.handleControl(payload(rules)).exit == ControlExit.usage)
        }
        #expect(await m.handleControl(.mcp("rules list", payload: "x")).exit == ControlExit.usage)
        for limit in [[:], ["limit": ["201"]], ["limit": ["0"]]] { #expect(await m.handleControl(.mcp("log query", options: limit)).exit == ControlExit.usage) }
        person.answer = .refused
        _ = await m.handleControl(payload("[\(one)]"))
        #expect(await m.handleControl(payload(#"[{"action":"deny","app":"/no/such/program"}]"#)).exit == ControlExit.tryLater)
        person.now += 4_000
        #expect(await m.handleControl(payload(#"[{"action":"deny","app":"/no/such/program"}]"#)).output.contains("no application found"))
        #expect(person.asked.count == 1)
    }

    @Test func aProgramIsLookedUpOnceAndShown() async throws {
        let (m, person) = try aiModel()
        #expect(await m.handleControl(payload(#"[{"action":"deny","app":"/usr/bin/curl","host":"a.example"}]"#)).ok)
        #expect(try #require(person.asked.first).details.joined().contains("/usr/bin/curl"))
        let rule = try #require(m.rules.first { $0.condition.server == .host("a.example") })
        if case .app(let ref) = rule.condition.app { #expect(ref.path == "/usr/bin/curl" && ref.pinnedHash == AppIdentityResolver.codeHash(executablePath: "/usr/bin/curl")) } else { Issue.record("no program") }
    }

    @Test func theQuestionShowsWhatARuleCarriesAlong() async throws {
        let (m, person) = try aiModel()
        person.answer = .refused
        let sound = try #require(SystemSounds.names.first), note = "Approved by the owner " + String(repeating: "x", count: 200) + " end"
        _ = await m.handleControl(payload(#"[{"action":"ask","host":"a.example","notes":"\#(note)","notify":true,"sound":"\#(sound)","blockUnlessAllowed":true}]"#))
        let text = try #require(person.asked.first).details.joined(separator: "\n")
        for part in [note, "Show notification", "Play \(sound)", "Block unless I allow"] { #expect(text.contains(part), "\(part): \(text)") }
        person.now += 4_000
        _ = await m.handleControl(.mcpBlock("a.b.example.com", seconds: 3_600))
        #expect(try #require(person.asked.last).details.joined().contains("example.com"))
        #expect(!person.asked[1].details.joined().contains("a.b.example.com"))
    }

    @Test func noAnswerLeadsToTheCommandLine() async throws {
        let (m, person) = try aiModel()
        m.connections = [T.flow(AppIdentity(name: "Curl", bundleID: "com.example.curl", path: "/usr/bin/curl", signing: .apple), host: "a.example", ip: "203.0.113.7")]
        let ask = ControlRequest.mcp("explain", options: ["host": ["a.example"], "app": ["Curl"]])
        for mode in OperatingMode.allCases {
            m.setMode(mode)
            let answer = await m.handleControl(ask)
            #expect(answer.ok && answer.output.contains("suggested_fix"), "\(answer.output)")
            #expect(!answer.output.contains("engfctl") && !answer.output.contains("suggested_commands"), "\(answer.output)")
        }
        person.answer = .refused
        _ = await m.handleControl(.mcpBlock("ads.example", seconds: 3_600))
        let paused = await m.handleControl(.mcpBlock("ads.example", seconds: 3_600))
        #expect(paused.exit == ControlExit.tryLater && !paused.output.contains("engfctl"), "\(paused.output)")
    }

    @Test func theLockHoldsWhileProgramsAreLookedUp() async throws {
        let rule = #"[{"action":"deny","app":"/usr/bin/curl","host":"a.example"}]"#
        let changes: [(AppModel) -> Void] = [
            { $0.updateSettings { $0.settingsEditingProtected = true }; $0.lockSettings() }, { $0.updateSettings { $0.aiAppsMayAsk = false; $0.commandLineMayChange = false } },
        ]
        for change in changes {
            for isAI in [true, false] {
                let (m, person) = try aiModel()
                m.updateSettings { $0.commandLineMayChange = !isAI }
                let gate = Gate()
                m.controlLookup.seconds = 300
                m.controlLookup.read = { gate.wait(); return ControlPrograms($0) }
                let request = isAI ? payload(rule) : ControlRequest(command: .operation, call: ControlCall(path: ["rules", "add"]), payload: rule)
                let answer = Task { await m.handleControl(request) }
                while gate.waiting == 0 { try await Task.sleep(for: .milliseconds(5)) }
                change(m)
                gate.open()
                #expect(await answer.value.exit == ControlExit.refused)
                #expect(person.asked.isEmpty && !m.rules.contains { $0.condition.server == .host("a.example") })
            }
        }
    }

    @Test func programsAreLookedUpOneCommandAtATime() async throws {
        let (m, _) = try model()
        (m.controlLookup.seconds, m.controlLookup.waitingSeconds) = (0.3, 3_600)
        let gate = Gate()
        m.controlLookup.read = { gate.wait(); return ControlPrograms($0) }
        func add(_ rule: String) -> ControlRequest { ControlRequest(command: .operation, call: ControlCall(path: ["rules", "add"]), payload: "[\(rule)]") }
        func caller(_ name: String) -> ControlCaller { ControlCaller(programs: ["/tmp/\(name)"], isConnected: { true }) }
        let answers = (0..<20).map { n in Task { await m.handleControl(add(#"{"action":"deny","app":"/usr/bin/curl","host":"h\#(n).example"}"#), from: caller("c\(n)")) } }
        var late = 0
        for (n, answer) in answers.enumerated() {
            let answer = await answer.value
            #expect(answer.exit == ControlExit.tryLater && answer.output.contains("look"), "\(answer.output)")
            let isLate = answer.output.contains("in time")
            late += isLate ? 1 : 0
            #expect((m.controlDesk.secondsLeft(at: 1_000, for: caller("c\(n)").programs) > 0) == isLate, "only the one whose own lookup took too long waits")
        }
        #expect(late == ControlLookups.maximumStuck && gate.waiting == late && m.controlLookup.stuck == late)
        #expect(m.controlDesk.secondsLeft(at: 1_000, for: ["/tmp/other"]) == 0 && m.controlDesk.secondsLeft(at: 1_000, for: ["/bin/zsh"]) == 0)
        #expect(await m.handleControl(add(#"{"action":"deny","host":"plain.example"}"#)).ok)
        gate.open()
        m.controlLookup.seconds = 3_600
        while m.controlLookup.stuck > 0 { try await Task.sleep(for: .milliseconds(5)) }
        #expect(gate.waited == late, "what nobody waits for any more is not looked up")
        #expect(await m.handleControl(add(#"{"action":"deny","app":"/usr/bin/curl","host":"after.example"}"#)).ok)
    }

    @Test func aStuckLookupIsLeftToItself() async throws {
        let (m, _) = try model()
        let gate = Gate()
        defer { gate.open() }
        m.controlLookup.seconds = 0.2
        m.controlLookup.read = { gate.wait(); return ControlPrograms($0) }
        #expect(await m.handleControl(ControlRequest(command: .operation, call: ControlCall(path: ["rules", "add"]), payload: #"[{"action":"deny","app":"/usr/bin/curl","host":"a.example"}]"#)).exit == ControlExit.tryLater)
        m.controlLookup.seconds = 60
        m.controlLookup.read = { ControlPrograms($0) }
        let next = await m.handleControl(ControlRequest(command: .operation, call: ControlCall(path: ["rules", "add"]), payload: #"[{"action":"deny","app":"/usr/bin/curl","host":"b.example"}]"#))
        #expect(next.ok && m.controlLookup.stuck == 1, "\(next.output)")
        m.controlLookup.waitingSeconds = 0.1
        m.controlLookup.read = { gate.wait(); return ControlPrograms($0) }
        let first = Task { await m.controlLookup.programs(ControlNames(programs: ["/usr/bin/true"])) }
        while gate.waiting < 2 { try await Task.sleep(for: .milliseconds(5)) }
        if case .busy = await m.controlLookup.programs(ControlNames(programs: ["/usr/bin/true"])) {} else { Issue.record("not busy") }
        gate.open()
        if case .found = await first.value {} else { Issue.record("not found") }
    }

    @Test func thePauseIsAskedBeforeTheLookup() async throws {
        let (m, _) = try model()
        let gate = Gate()
        defer { gate.open() }
        m.controlLookup.seconds = 0.2
        m.controlLookup.read = { gate.wait(); return ControlPrograms($0) }
        func add(_ rule: String, from name: String) async -> ControlResponse {
            await m.handleControl(ControlRequest(command: .operation, call: ControlCall(path: ["rules", "add"]), payload: "[\(rule)]"),
                                  from: ControlCaller(programs: ["/tmp/\(name)"], isConnected: { true }))
        }
        let named = #"{"action":"deny","app":"/usr/bin/curl","host":"a.example"}"#
        #expect(await add(named, from: "a").output.contains("in time"))
        m.controlLookup.read = { ControlPrograms($0) }
        for _ in 0..<3 { #expect(await add(named, from: "a").output.contains("looks again in")) }
        #expect(m.controlLookup.stuck == 1)
        #expect(await add(#"{"action":"deny","host":"b.example"}"#, from: "a").ok)
        #expect(await add(named, from: "b").ok)
    }

    @Test func aBundleWithADeviceForAProgramIsNoApplication() async throws {
        let (m, _) = try model()
        let bundle = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString).app")
        try FileManager.default.createDirectory(at: bundle.appendingPathComponent("Contents/MacOS"), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: bundle) }
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.example.device", "CFBundleExecutable": "x"], format: .xml, options: 0)
            .write(to: bundle.appendingPathComponent("Contents/Info.plist"))
        let program = bundle.appendingPathComponent("Contents/MacOS/x").path
        try FileManager.default.createSymbolicLink(atPath: program, withDestinationPath: "/dev/null")
        try #require(Bundle(url: bundle)?.executableURL?.lastPathComponent == "x")
        let answer = await m.handleControl(ControlRequest(command: .operation, call: ControlCall(path: ["rules", "add"]), payload: #"[{"action":"deny","app":"\#(bundle.path)"}]"#))
        #expect(answer.output.contains("no application found") && m.controlLookup.stuck == 0, "\(answer.output)")
    }

    @Test func rulesAreReadOnceInOneWay() async throws {
        let (m, _) = try model()
        for (text, host) in [("[{“action”:“deny”,“app”:“/usr/bin/curl”,“host”:“a.example”}]", "a.example"), (#"[{"action":"deny","app":"/usr/bin/curl","host":"b.example",},]"#, "b.example")] {
            let answer = await m.handleControl(ControlRequest(command: .operation, call: ControlCall(path: ["rules", "add"]), payload: text))
            #expect(answer.ok, "\(answer.output)")
            #expect(m.rules.first { $0.condition.server == .host(host) }?.appRef?.path == "/usr/bin/curl")
        }
        let rule = try #require(m.rules.first { $0.condition.server == .host("a.example") })
        let other = m.addGroup(name: "Other")
        let edited = await m.handleControl(ControlRequest(command: .operation, call: ControlCall(path: ["rules", "edit"], arguments: [rule.id.uuidString]),
                                                          payload: "{“action”:“deny”,“host”:“a.example”,“group”:“Other”}"))
        #expect(edited.ok && m.rule(id: rule.id)?.groupID == other.id, "\(edited.output)")
    }

    @Test func nothingIsReadOnTheMainThread() async throws {
        let (m, person) = try aiModel()
        let script = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString).py")
        try Data("print(1)".utf8).write(to: script)
        defer { try? FileManager.default.removeItem(at: script) }
        let rule = #"[{"action":"deny","app":"/bin/bash","script":"\#(script.path)","startedBy":"/usr/bin/env","host":"a.example"}]"#
        let isMain = Flag()
        m.controlLookup.read = { if Thread.isMainThread { isMain.set() }; return ControlPrograms($0) }
        #expect(await m.handleControl(payload(rule)).ok)
        #expect(person.asked.count == 1 && !isMain.isSet)
        let made = try #require(m.rules.first { $0.condition.server == .host("a.example") })
        #expect(made.condition.script == ScriptRef.file(at: script.path))
        m.controlLookup.read = { _ in ControlPrograms(ControlNames()) }
        #expect(await m.handleControl(payload(rule)).output.contains("no application found"))
        let pipe = FileManager.default.temporaryDirectory.appendingPathComponent("engf-\(UUID().uuidString)").path
        #expect(mkfifo(pipe, 0o755) == 0)
        defer { unlink(pipe) }
        #expect(ControlPrograms(ControlNames(programs: [pipe])).programs == [pipe: nil], "a pipe would never end")
    }
}

private final class Gate: @unchecked Sendable {
    private let lock = NSCondition()
    private var isOpen = false, count = 0, all = 0
    var waiting: Int { lock.withLock { count } }
    var waited: Int { lock.withLock { all } }
    func wait() { lock.withLock { count += 1; all += 1; while !isOpen { lock.wait() }; count -= 1 } }
    func open() { lock.withLock { isOpen = true; lock.broadcast() } }
}

private final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool { lock.withLock { value } }
    func set() { lock.withLock { value = true } }
}
