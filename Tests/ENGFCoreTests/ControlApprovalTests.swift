import Foundation
import Testing
@testable import ENGFCore

@Suite("engfctl approval") struct ControlApprovalTests {
    @Test func textFromOutsideStaysOnePlainLine() {
        #expect(ControlApproval.line("Work\nAllowed by eNGF\u{2028}x\ty") == "Work Allowed by eNGF x y")
        #expect(ControlApproval.line("a\u{202E}txt\u{200B}\u{2066}b\u{E0041}\u{3164}\u{2800}") == "atxtb")
        #expect(ControlApproval.line("a" + String(repeating: " \u{3000}", count: 400) + "b") == "a b")
        #expect(ControlApproval.line("e" + String(repeating: "\u{301}", count: 50) + "x").unicodeScalars.count == 4)
        let long = ControlApproval.line(String(repeating: "x", count: 5_000), limit: 40)
        #expect(long.count == 41 && long.hasSuffix("…"), "what was cut is marked")
        #expect(ControlApproval.line("/tmp/Sa\u{200B}fari", marksHidden: true) == "/tmp/Sa\u{FFFD}fari")
        #expect(ControlApproval.line("Zażółć 规则") == "Zażółć 规则")
    }

    @Test func theDeskHearsWhatTheAppSees() throws {
        func now(_ time: TimeInterval, screen: Bool = true, connected: Bool = true) -> ControlDesk.Now { .init(time: time, isScreenThere: screen, isConnected: connected) }
        let own = "/tmp/engfctl", rude = [own, "/tmp/rude"], other = [own, "/bin/zsh"]
        for (answer, exit, waits) in [(ControlAnswer.approved, ControlExit.refused, 0), (.refused, ControlExit.refused, 60), (.notByHand, ControlExit.refused, 60),
                                      (.timedOut, ControlExit.tryLater, 60), (.screenLocked, ControlExit.tryLater, 60), (.callerGone, ControlExit.tryLater, 60)] {
            let desk = ControlDesk(own: own), ticket = try desk.open(for: rude, now(0)).get()
            #expect(desk.obstacle(for: other, now(0))?.message.contains("already asking") == true)
            #expect(desk.ending(ticket, now(1)) == nil && desk.ending(ticket, now(60)) == .timedOut)
            #expect(desk.ending(ticket, now(1, screen: false)) == .screenLocked && desk.ending(ticket, now(1, connected: false)) == .callerGone)
            #expect(desk.answer(ticket, answer, now(0)) == answer && answer.notice.exit == exit)
            #expect(desk.takes(ticket, isSame: true) == (answer == .approved) && !desk.takes(ticket, isSame: true))
            desk.close(ticket)
            #expect(desk.obstacle(for: rude, now(0))?.message.contains("in \(waits) s") == (waits > 0 ? true : nil), "\(answer)")
        }
        let desk = ControlDesk(own: own)
        #expect(desk.obstacle(for: rude, now(0, screen: false)) == ControlAnswer.screenLocked.notice)
        let ticket = try desk.open(for: rude, now(0)).get()
        #expect(desk.answer(ticket, .approved, mayAct: false, now(0)) == .notByHand)
        desk.close(ticket)
        desk.stalled(at: 1_000, from: rude)
        #expect(desk.secondsToLookup(at: 1_000, for: rude) == 120 && desk.secondsToLookup(at: 1_000, for: other) == 0 && ControlNotice.changed.exit == ControlExit.tryLater)
    }

    @Test func everySettingACommandCanWriteIsSorted() throws {
        var on = AppSettings()
        for setting in ControlSetting.all where setting.isWritable {
            if setting.rangeText == "on or off" { on = try setting.applying("on", to: on).get() }
        }
        let tightening: Set<String> = ["notifications", "dns-protection", "show-alerts", "play-alert-sound", "notify-on-prompts", "notify-on-threats",
                                       "auto-update-blocklists", "review-blocklist-updates", "auto-lockdown-on-critical", "volume-baseline",
                                       "spoof-detection", "mark-auto-rules-unapproved", "block-when-closed"]
        for setting in ControlSetting.all where setting.isWritable {
            guard setting.rangeText == "on or off" else { continue }
            let off = try setting.applying("off", to: on).get()
            #expect(!setting.loosens(from: on, to: on))
            #expect(setting.loosens(from: on, to: off) == (setting.name != "allow-incoming-from-local-network"), "\(setting.name) off")
            #expect(setting.loosens(from: off, to: on) != tightening.contains(setting.name), "\(setting.name) on")
        }
        func loosens(_ name: String, _ value: String) throws -> Bool {
            let setting = try #require(ControlSetting.named(name))
            return setting.loosens(from: AppSettings(), to: try setting.applying(value, to: AppSettings()).get())
        }
        #expect(try loosens("history-retention-days", "1") && !loosens("history-retention-days", "3650"))
        #expect(try loosens("alert-timeout", "10") && loosens("alert-timeout", "600"))
        #expect(try !loosens("unused-rule-days", "5"))
        #expect(ControlSetting.named("command-line-asks-first") == nil && !ControlSetting.all.contains { $0.name.contains("ask") || $0.name.contains("engfctl") })
    }

    @Test func onlyAPlainDenyOnlyBlocks() {
        let base = Rule(action: .deny, condition: RuleCondition(server: .host("a.example")), groupID: UUID())
        func with(_ change: (inout Rule) -> Void) -> Bool { var r = base; change(&r); return RuleTightening.onlyBlocks(r) }
        #expect(with { _ in })
        #expect(with { $0.name = "x"; $0.isPriority = true; $0.coversHelpers = true; $0.scheduleID = UUID(); $0.extras = RuleExtras(alert: true) })
        #expect(!with { $0.action = .allow } && !with { $0.action = .ask } && !with { $0.action = .pass })
        #expect(!with { $0.scheduledAction = .allow } && with { $0.scheduledAction = .deny })
        #expect(!with { $0.extras = RuleExtras(hostGroupID: UUID()) } && !with { $0.extras = RuleExtras(appGroupID: UUID()) })
        #expect(!with { $0.exceptionForBlocklistID = UUID() } && !with { $0.routeIfUnavailable = .direct } && !with { $0.blocksUnlessAllowed = true })
        var allow = base; allow.action = .allow
        var off = allow; off.isEnabled = false
        #expect(RuleTightening.mayLoosen(off, to: allow), "the settings lock lets any rule be turned on, a program has to ask")
        #expect(!RuleTightening.mayLoosen(allow, to: base) && RuleTightening.mayLoosen(base, to: allow))
        #expect(RuleTightening.mayLoosen(allow, to: off))
        var renamed = off; renamed.name = "n"
        #expect(!RuleTightening.mayLoosen(off, to: renamed))
        var offDeny = base; offDeny.isEnabled = false
        #expect(RuleTightening.mayLoosen(offDeny, to: off) && !RuleTightening.mayLoosen(off, to: offDeny))
    }

    @Test func theQuestionIsOnAlsoForSettingsSavedBefore() throws {
        var saved = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(AppSettings())) as? [String: Any])
        saved["commandLineAsksFirst"] = nil
        saved["commandLineMayChange"] = true
        let read = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: saved))
        #expect(read.commandLineMayChange && read.commandLineAsksFirst)
        var off = AppSettings()
        off.commandLineAsksFirst = false
        #expect(off.keepingLocal(from: AppSettings()).commandLineAsksFirst, "a restored or synced file cannot turn it off")
        #expect(Localization.inEnglish { AppSettings().loweredProtection(by: off) } == ["changes from the command line without a question"])
    }

    @Test func onlyCommandsThatChangeWaitLong() throws {
        func waits(_ line: String) throws -> Bool { try #require(ControlRequest(arguments: line.split(separator: " ").map(String.init))).mayBeAsked }
        #expect(try waits("rules delete x") && waits("group off x") && waits("profile use x") && waits("settings set mode allow"))
        #expect(try !waits("status") && !waits("rules list") && !waits("block a.example --ttl 5m") && !waits("log 5") && !waits("rules show x"))
    }

    @Test func theSocketTellsWhoCallsAndWhetherItStillWaits() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let seen = Seen()
        let server = try ControlServer(path: path) { _, caller, _ in seen.set(caller) }
        defer { server.stop() }
        let request = try #require(ControlRequest(arguments: ["group", "off", "x"]))
        var client = try idle(1, at: path)
        defer { client.forEach { close($0) } }
        ControlWire.writeLine(try JSONEncoder().encode(request), to: client[0])
        while seen.caller == nil { try await Task.sleep(for: .milliseconds(10)) }
        let caller = try #require(seen.caller)
        #expect(caller.isConnected())
        #expect(caller.programs.first == AppIdentityResolver.executablePath(pid: getpid()))
        close(client.removeFirst())
        #expect(!caller.isConnected(), "a client that gave up is seen")
        do { _ = try ControlClient.send(request, to: path, patience: 1); Issue.record("answered") } catch ControlError.noAnswer {}
    }

    @Test func aServerThatHangsUpIsNotAnUnreadableAnswer() throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        defer { close(fd); unlink(path) }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        #expect(withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, size) } } == 0)
        #expect(listen(fd, 1) == 0)
        Thread.detachNewThread {
            let peer = accept(fd, nil, nil)
            var buffer = [UInt8](repeating: 0, count: 4_096)
            _ = read(peer, &buffer, buffer.count)
            close(peer)
        }
        do {
            _ = try ControlClient.send(ControlRequest(command: .status), to: path)
            Issue.record("answered")
        } catch ControlError.closed {}
    }

    private func ends(_ fd: Int32) async throws { while ControlWire.isWaiting(fd) { try await Task.sleep(for: .milliseconds(10)) } }

    @Test(.timeLimit(.minutes(5))) func aClientThatDribblesDoesNotHoldTheOthersUp() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let server = try ControlServer(path: path, requestSeconds: 1) { _, _, reply in reply(ControlResponse(ok: true, output: "done")) }
        defer { server.stop() }
        let slow = try idle(1, at: path)[0]
        defer { close(slow) }
        let dribble = Task.detached { while !Task.isCancelled { _ = write(slow, "x", 1); try? await Task.sleep(for: .milliseconds(50)) } }
        defer { dribble.cancel() }
        #expect(try ControlClient.send(ControlRequest(command: .status), to: path).ok)
        try await ends(slow)
    }

    private func idle(_ count: Int, at path: String) throws -> [Int32] {
        var address = try ControlWire.address(path)
        return try (0..<count).map { _ in
            let fd = try ControlWire.open()
            #expect(ControlWire.withAddress(&address) { connect(fd, $0, $1) } == 0)
            return fd
        }
    }

    @Test(.timeLimit(.minutes(5))) func idleConnectionsHoldNobodyUp() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock", other = path + "2"
        let server = try ControlServer(path: path, requestSeconds: 3_600) { _, _, reply in reply(ControlResponse(ok: true, output: "done")) }
        defer { server.stop() }
        var open = try idle(8, at: path)
        defer { open.forEach { close($0) } }
        for _ in 0..<5 {
            #expect(try ControlClient.send(ControlRequest(command: .status), to: path).ok)
            #expect(open.allSatisfy(ControlWire.isWaiting))
        }
        open += try idle(ControlServer.maximumReadings + 10, at: path)
        #expect(try ControlClient.send(ControlRequest(command: .status), to: path).ok)
        try await ends(open[0])
        #expect(ControlWire.isWaiting(try #require(open.last)))
        let short = try ControlServer(path: other, requestSeconds: 0.1) { _, _, _ in }
        defer { short.stop() }
        open += try idle(1, at: other)
        try await ends(try #require(open.last))
        #expect(ControlWire.requestSeconds == 3)
    }

    @Test func aFloodOfConnectionsDoesNotStopACommand() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let server = try ControlServer(path: path) { _, _, reply in reply(ControlResponse(ok: true, output: "done")) }
        defer { server.stop() }
        let flood = Flood(path)
        flood.start(threads: 4)
        defer { flood.stop() }
        try await Task.sleep(for: .milliseconds(200))
        var answered = 0
        for _ in 0..<20 {
            answered += (try? ControlClient.send(ControlRequest(command: .status), to: path).ok) == true ? 1 : 0
        }
        #expect(answered == 20 && flood.opened > ControlServer.maximumReadings, "\(answered) of 20, \(flood.opened) connections")
    }

    @Test func aFloodPushesOutItsOwnConnections() {
        #expect(ControlServer.leaving([(7, 1), (8, 1), (9, 1), (8, 1), (9, 1), (9, 1)]) == 2)
        #expect(ControlServer.leaving([(7, 1), (8, 5), (7, 3)]) == 1)
        #expect(ControlServer.leaving([(7, 1), (8, 1)]) == 0 && ControlServer.leaving([]) == nil)
    }

    private func silent(_ count: Int, at path: String) throws -> [Int32] {
        let open = try idle(count, at: path), request = try JSONEncoder().encode(ControlRequest(command: .rulesList))
        for fd in open { ControlWire.writeLine(request, to: fd) }
        return open
    }

    private func isOver(_ fd: Int32) -> Bool {
        send(fd, "x", 1, MSG_DONTWAIT) < 0 && errno == EPIPE
    }

    private static let long = String(repeating: "a rule\n", count: 200_000)
    private static let answers: ControlServer.Handler = { request, _, reply in
        reply(ControlResponse(ok: true, output: request.command == .rulesList ? long : "done"))
    }

    @Test(.timeLimit(.minutes(5))) func answersNobodyReadsHoldNothingUp() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let server = try ControlServer(path: path, requestSeconds: 60, limits: ControlLimits(commands: 500, ofOneProcess: 500, answerSeconds: 3_600, answerBytes: .max / 2), handler: Self.answers)
        defer { server.stop() }
        var open: [Int32] = []
        defer { open.forEach { close($0) } }
        for _ in 0..<8 {
            let some = try silent(20, at: path)
            open += some
            for fd in some { while ControlWire.isWaiting(fd) { try await Task.sleep(for: .milliseconds(5)) } }
        }
        for rank in [DispatchQoS.QoSClass.background, .utility, .default, .userInitiated] {
            await withCheckedContinuation { done in DispatchQueue.global(qos: rank).async { done.resume() } }
        }
        #expect(try ControlClient.send(ControlRequest(command: .status), to: path).output == "done")
        #expect(try ControlClient.send(ControlRequest(command: .rulesList), to: path).output == Self.long)
        #expect(!open.contains(where: isOver), "none of them was closed to get there")
    }

    @Test(.timeLimit(.minutes(5))) func anAnswerHasOneTimeLimitHoweverItIsRead() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let server = try ControlServer(path: path, requestSeconds: 60, limits: ControlLimits(answerSeconds: 1), handler: Self.answers)
        defer { server.stop() }
        let open = try silent(2, at: path)
        defer { open.forEach { close($0) } }
        var byte: UInt8 = 0, taken = 0
        while !isOver(open[0]) || !isOver(open[1]) {
            if !isOver(open[1]) { taken += read(open[1], &byte, 1) }
            try await Task.sleep(for: .milliseconds(20))
        }
        #expect(taken > 0 && taken < Self.long.utf8.count)
        #expect(ControlLimits().answerSeconds == 10)
    }

    @Test(.timeLimit(.minutes(5))) func aCommandBeyondTheLimitsIsTurnedAwayUndone() async throws {
        let limits = ControlLimits(commands: 9, ofOneProcess: 2, answerSeconds: 3_600)
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock", run = Counter()
        let server = try ControlServer(path: path, requestSeconds: 60, limits: limits) { request, caller, reply in
            run.enter()
            Self.answers(request, caller, reply)
        }
        defer { server.stop() }
        let open = try silent(2, at: path)
        for fd in open { while ControlWire.isWaiting(fd) { try await Task.sleep(for: .milliseconds(5)) } }
        let refused = try ControlClient.send(ControlRequest(command: .status), to: path)
        #expect(!refused.ok && refused.exit == ControlExit.tryLater && run.most == 2, "\(refused)")
        open.forEach { close($0) }
        while try !ControlClient.send(ControlRequest(command: .status), to: path).ok { try await Task.sleep(for: .milliseconds(5)) }
        #expect(run.most == 3)
    }

    @Test(.timeLimit(.minutes(5))) func anAnswerNobodyReadsMakesWayForTheNextCommand() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let server = try ControlServer(path: path, requestSeconds: 60, limits: ControlLimits(commands: 2, answerSeconds: 3_600), handler: Self.answers)
        defer { server.stop() }
        var open: [Int32] = []
        defer { open.forEach { close($0) } }
        for _ in 0..<2 {
            open += try silent(1, at: path)
            while ControlWire.isWaiting(try #require(open.last)) { try await Task.sleep(for: .milliseconds(5)) }
        }
        #expect(!isOver(open[0]) && !isOver(open[1]))
        #expect(try ControlClient.send(ControlRequest(command: .status), to: path).output == "done")
        while !isOver(open[0]) { try await Task.sleep(for: .milliseconds(5)) }
        #expect(!isOver(open[1]), "one was enough, the oldest")
        #expect(!ControlWire.readLine(open[0], limit: ControlWire.maximumReply).isWhole)
    }

    @Test(.timeLimit(.minutes(5))) func aCommandThatIsStillLookedAfterMakesNoWay() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock", held = Held()
        let server = try ControlServer(path: path, requestSeconds: 60, limits: ControlLimits(commands: 2)) { request, _, reply in
            if request.command == .rulesList { held.keep(reply) } else { reply(ControlResponse(ok: true, output: "done")) }
        }
        defer { server.stop() }
        let open = try silent(2, at: path)
        defer { open.forEach { close($0) } }
        while held.count < 2 { try await Task.sleep(for: .milliseconds(5)) }
        #expect(try ControlClient.send(ControlRequest(command: .status), to: path).exit == ControlExit.tryLater)
        #expect(open.allSatisfy(ControlWire.isWaiting))
        held.answer(ControlResponse(ok: true, output: "late"))
        for fd in open { #expect(ControlWire.readLine(fd, limit: 1_000).isWhole) }
    }

    @Test(.timeLimit(.minutes(5))) func answersThatWaitHaveOneLimitOfBytes() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let limits = ControlLimits(answerSeconds: 3_600, answerBytes: Self.long.utf8.count * 5 / 2)
        let server = try ControlServer(path: path, requestSeconds: 60, limits: limits, handler: Self.answers)
        defer { server.stop() }
        var open: [Int32] = []
        defer { open.forEach { close($0) } }
        for _ in 0..<4 {
            open += try silent(1, at: path)
            while ControlWire.isWaiting(try #require(open.last)) { try await Task.sleep(for: .milliseconds(5)) }
        }
        while !isOver(open[0]) || !isOver(open[1]) { try await Task.sleep(for: .milliseconds(5)) }
        #expect(!isOver(open[2]) && !isOver(open[3]))
        #expect(try ControlClient.send(ControlRequest(command: .rulesList), to: path).output == Self.long)
        #expect(ControlLimits().answerBytes == 128 << 20 && ControlLimits().commands == 64 && ControlLimits().ofOneProcess == 16)
    }

    @Test(.timeLimit(.minutes(5))) func anAnswerThatMakesWayBeforeItIsSentSaysSo() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock", held = Held()
        let limits = ControlLimits(answerSeconds: 3_600, answerBytes: Self.long.utf8.count * 3 / 2)
        let server = try ControlServer(path: path, requestSeconds: 60, limits: limits) { _, _, reply in held.keep(reply) }
        defer { server.stop() }
        let open = try silent(2, at: path)
        defer { open.forEach { close($0) } }
        while held.count < 2 { try await Task.sleep(for: .milliseconds(5)) }
        held.answer(ControlResponse(ok: true, output: Self.long))
        let answers = try open.map { try JSONDecoder().decode(ControlResponse.self, from: ControlWire.readLine($0, limit: ControlWire.maximumReply).line) }
        #expect(answers.count { $0.ok && $0.output == Self.long } == 1)
        #expect(answers.count { !$0.ok && $0.exit == ControlExit.tryLater && $0.output.hasSuffix(ControlWire.wasLookedAfter) } == 1)
    }

    @Test(.timeLimit(.minutes(5))) func anAnswerCutOffSaysSo() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        var address = try ControlWire.address(path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        defer { close(fd); unlink(path) }
        #expect(ControlWire.withAddress(&address) { bind(fd, $0, $1) } == 0 && listen(fd, 1) == 0)
        Thread.detachNewThread {
            let peer = accept(fd, nil, nil)
            _ = ControlWire.readLine(peer, limit: 10_000)
            _ = write(peer, "{\"ok\":true", 10)
            close(peer)
        }
        do {
            _ = try ControlClient.send(ControlRequest(command: .status), to: path)
            Issue.record("answered")
        } catch ControlError.cutOff {
            #expect(ControlError.cutOff.localizedDescription.contains("carried the command out or refused it"))
        }
    }

    @Test func theLiveLogWaitsWhileENGFIsBusy() throws {
        let busy = ControlResponse(ok: false, output: "busy", exit: ControlExit.tryLater)
        func follow(_ answers: [Result<ControlResponse, ControlError>]) throws -> (exit: Int32, shown: [String], pauses: Int, asked: [Int64?]) {
            var left = answers[...], shown: [String] = [], pauses = 0, asked: [Int64?] = []
            let exit = try ControlClient.stream(ControlRequest(command: .log, after: LogStream.start), send: { request in
                asked.append(request.after)
                return try (left.popFirst() ?? .success(ControlResponse(ok: false, output: "over", exit: 1))).get()
            }, pause: { pauses += 1 }) { text, isAnswer in shown.append(isAnswer ? text : "error " + text) }
            return (exit, shown, pauses, asked)
        }
        let later = try follow([.success(busy), .failure(.cutOff), .success(ControlResponse(ok: true, output: "head", cursor: 5)), .success(busy), .success(ControlResponse(ok: true, output: "one", cursor: 6))])
        #expect(later.exit == 1 && later.shown == ["head", "one", "error over\n"] && later.asked == [LogStream.start, LogStream.start, LogStream.start, 5, 5, 6])
        let never = try follow(Array(repeating: .success(busy), count: 100))
        #expect(never.exit == ControlExit.tryLater && never.shown == ["error busy\n"] && never.pauses == ControlClient.streamTries)
        #expect(throws: ControlError.self) { try follow([.failure(.notRunning)]) }
    }

    @Test(.timeLimit(.minutes(5))) func placesComeBackAlsoWithoutAnAnswer() throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let server = try ControlServer(path: path, requestSeconds: 60, limits: ControlLimits(commands: 1)) { request, _, reply in
            guard request.command == .status else { return }
            reply(ControlResponse(ok: true, output: "done"))
            reply(ControlResponse(ok: true, output: "twice"))
        }
        defer { server.stop() }
        for _ in 0..<3 {
            do { _ = try ControlClient.send(ControlRequest(command: .rulesList), to: path); Issue.record("answered") } catch ControlError.closed {}
            #expect(try ControlClient.send(ControlRequest(command: .status), to: path).output == "done")
        }
        let garbage = try idle(1, at: path)[0]
        defer { close(garbage) }
        ControlWire.writeLine(Data("{}".utf8), to: garbage)
        while ControlWire.isWaiting(garbage) { usleep(5_000) }
        #expect(try ControlClient.send(ControlRequest(command: .status), to: path).output == "done")
    }

    @Test func requestsAreHandedOverOneAfterAnother() async throws {
        let path = "/tmp/engf-\(UUID().uuidString.prefix(8)).sock"
        let running = Counter()
        let server = try ControlServer(path: path) { _, _, reply in
            running.enter()
            Thread.sleep(forTimeInterval: 0.02)
            running.leave()
            reply(ControlResponse(ok: true, output: "done"))
        }
        defer { server.stop() }
        try await withThrowingTaskGroup(of: Bool.self) { group in
            for _ in 0..<6 { group.addTask { try ControlClient.send(ControlRequest(command: .status), to: path).ok } }
            for try await ok in group { #expect(ok) }
        }
        #expect(running.most == 1)
    }

    private final class Flood: @unchecked Sendable {
        private let path: String, lock = NSLock()
        private var isOn = true, count = 0
        init(_ path: String) { self.path = path }
        var opened: Int { lock.withLock { count } }
        func stop() { lock.withLock { isOn = false } }
        func start(threads: Int) {
            for _ in 0..<threads {
                Thread.detachNewThread { [self] in
                    guard var address = try? ControlWire.address(path) else { return }
                    var held: [Int32] = []
                    while lock.withLock({ isOn }) {
                        guard let fd = try? ControlWire.open() else { continue }
                        if ControlWire.withAddress(&address, { connect(fd, $0, $1) }) == 0 { lock.withLock { count += 1 } }
                        held.append(fd)
                        if held.count > 40 { close(held.removeFirst()) }
                    }
                    held.forEach { close($0) }
                }
            }
        }
    }

    private final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var now = 0, highest = 0
        var most: Int { lock.withLock { highest } }
        func enter() { lock.withLock { now += 1; highest = max(highest, now) } }
        func leave() { lock.withLock { now -= 1 } }
    }

    private final class Held: @unchecked Sendable {
        private let lock = NSLock()
        private var replies: [@Sendable (ControlResponse) -> Void] = []
        var count: Int { lock.withLock { replies.count } }
        func keep(_ reply: @escaping @Sendable (ControlResponse) -> Void) { lock.withLock { replies.append(reply) } }
        func answer(_ response: ControlResponse) { lock.withLock { replies }.forEach { $0(response) } }
    }

    private final class Seen: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: ControlCaller?
        var caller: ControlCaller? { lock.withLock { stored } }
        func set(_ caller: ControlCaller) { lock.withLock { stored = caller } }
    }
}
