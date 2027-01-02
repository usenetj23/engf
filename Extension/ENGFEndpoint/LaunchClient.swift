import EndpointSecurity
import ENGFCore
import Foundation

final class LaunchClient: EndpointCapability {
    private static let safetyMargin: UInt64 = 5_000_000
    private static let readQueue = DispatchQueue(label: "launches.read", qos: .userInitiated, attributes: .concurrent)
    private static let deadlineQueue = DispatchQueue(label: "launches.deadline", qos: .userInitiated)

    private let engine: LaunchEngine
    private let loss: EventLossCounter
    private let lock = NSLock()
    private var client: OpaquePointer?
    private var mutesApplePrograms = false

    init(engine: LaunchEngine, loss: EventLossCounter) {
        self.engine = engine; self.loss = loss
    }

    func start() -> EndpointClientState {
        lock.withLock { startLocked() }
    }

    private func startLocked() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("launches", loss: loss, handler: { [engine] in Self.handle($0, $1, engine) }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
        }
        guard let client else { return .failed }
        guard es_unsubscribe_all(client) == ES_RETURN_SUCCESS, es_unmute_all_paths(client) == ES_RETURN_SUCCESS, muteLocked(client),
              es_clear_cache(client) == ES_CLEAR_CACHE_RESULT_SUCCESS, ES.subscribe(client, [ES_EVENT_TYPE_AUTH_EXEC]) else {
            ES.log.error("could not watch program launches")
            es_unsubscribe_all(client)
            return .failed
        }
        return .running
    }

    private func muteLocked(_ client: OpaquePointer) -> Bool {
        mutesApplePrograms = !engine.policy.asks
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS else { return false }
        guard mutesApplePrograms else { return true }
        return LaunchPolicy.appleOnlyPrefixes.allSatisfy { es_mute_path(client, $0, ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS }
    }

    func stop() {
        lock.withLock {
            guard let client else { return }
            es_unsubscribe_all(client)
            es_clear_cache(client)
        }
    }

    func policyChanged() {
        lock.withLock {
            guard let client else { return }
            if mutesApplePrograms == engine.policy.asks, !muteLocked(client) { ES.log.error("could not change which launches are watched") }
            es_clear_cache(client)
        }
    }

    private static func handle(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ engine: LaunchEngine) {
        guard message.pointee.action_type == ES_ACTION_TYPE_AUTH else { return }
        guard message.pointee.event_type == ES_EVENT_TYPE_AUTH_EXEC else {
            es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false)
            return
        }
        let target = message.pointee.event.exec.target.pointee, snapshot = engine.snapshot, policy = snapshot.policy
        guard ES.timeLeft(message.pointee.deadline) >= safetyMargin else { return answerLate(client, message, engine, snapshot) }
        let (named, unnamed) = (judge(message.pointee, policy, isProven: true), judge(message.pointee, policy, isProven: false))
        if named.verdict.denies == unnamed.verdict.denies, named.check == unnamed.check { return answer(client, message, engine, snapshot, isProven: false, isCached: true) }
        ES.withProof(of: target, client, message, hangs: { true }) { client, message, isProven in
            answer(client, message, engine, engine.snapshot, isProven: isProven ?? false, isCached: isProven == true)
        }
    }

    private static func answerLate(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ engine: LaunchEngine, _ snapshot: LaunchEngine.Snapshot) {
        let isProven = ES.isNameProven(message.pointee.event.exec.target.pointee, version: message.pointee.version) ?? true
        guard judge(message.pointee, snapshot.policy, isProven: isProven).verdict.denies else {
            es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false)
            return
        }
        es_respond_auth_result(client, message, ES_AUTH_RESULT_DENY, false)
        noteDenied(message, engine)
    }

    private static func judge(_ message: es_message_t, _ policy: LaunchPolicy, isProven: Bool) -> (verdict: LaunchVerdict, check: LaunchCheck) {
        let target = message.event.exec.target.pointee, isValid = CodeSigningFlags.isValid(target.codesigning_flags)
        let hasScript = message.version >= 2 && message.event.exec.script != nil
        return withUnsafeBytes(of: target.cdhash) { hash in
            (policy.decide(codeHash: hash, signingID: raw(target.signing_id), teamID: raw(target.team_id), isPlatform: target.is_platform_binary, isValid: isValid, isProven: isProven),
             policy.check(codeHash: hash, signingID: raw(target.signing_id), teamID: raw(target.team_id), isPlatform: target.is_platform_binary, isValid: isValid, isProven: isProven,
                          hasScript: hasScript))
        }
    }

    private static func answer(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ engine: LaunchEngine, _ snapshot: LaunchEngine.Snapshot,
                               isProven: Bool, isCached: Bool) {
        let policy = snapshot.policy
        let target = message.pointee.event.exec.target.pointee
        let (verdict, check) = judge(message.pointee, policy, isProven: isProven)
        if verdict.denies {
            es_respond_auth_result(client, message, ES_AUTH_RESULT_DENY, isCached)
            clearIfStale(client, engine, snapshot.generation)
            noteDenied(message, engine)
            return
        }
        let script = message.pointee.version >= 2 ? message.pointee.event.exec.script : nil
        switch check {
        case .none:
            es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, isCached && !policy.asks)
            if !policy.asks { clearIfStale(client, engine, snapshot.generation) }
        case .program:
            let file = target.executable.pointee, path = exactPath(file)
            let question = LaunchQuestion(kind: .program, path: path.value, isPathExact: path.isExact, codeHash: hex(target.cdhash),
                                          signingID: ES.nonEmpty(target.signing_id).map(CaptureProcess.cut), teamID: ES.nonEmpty(target.team_id).map(CaptureProcess.cut),
                                          startedBy: startedBy(message), at: Date())
            ask(client, message, file, question, policy, engine)
        case .script:
            guard let script else {
                es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false)
                return
            }
            let file = script.pointee, path = exactPath(file)
            let question = LaunchQuestion(kind: .script, path: path.value, isPathExact: path.isExact,
                                          interpreter: CaptureProcess.cut(ES.text(target.executable.pointee.path).value), startedBy: startedBy(message), at: Date())
            ask(client, message, file, question, policy, engine)
        }
    }

    private static func clearIfStale(_ client: OpaquePointer, _ engine: LaunchEngine, _ generation: UInt64) {
        if !engine.isCurrent(generation) { es_clear_cache(client) }
    }

    private static func ask(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ file: es_file_t, _ question: LaunchQuestion,
                            _ policy: LaunchPolicy, _ engine: LaunchEngine) {
        var question = question
        let stamp = LaunchFiles.stamp(file.stat), device = file.stat.st_dev
        question.stamp = stamp
        question.isOnNetworkVolume = !LaunchFiles.isLocal(device: device)
        let allowedByStamp = question.kind == .script && question.isPathExact && !question.isOnNetworkVolume
            && policy.allowsStamp(path: question.path, stamp: stamp)
        if engine.isKnownUnquarantined(stamp) || allowedByStamp {
            es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false)
            return
        }
        guard question.isPathExact, !question.isOnNetworkVolume, !engine.reads.isSlow(device: device) else {
            answerUnread(client, message, &question, engine)
            return
        }
        askLater(client, message, question, device: device, engine)
    }

    private static func answerUnread(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ question: inout LaunchQuestion, _ engine: LaunchEngine) {
        question.isUnread = true
        let allows = answerWithoutReading(&question, engine)
        es_respond_auth_result(client, message, allows ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false)
        engine.noteQuestion(question)
    }

    private static func askLater(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ question: LaunchQuestion,
                                 device: dev_t, _ engine: LaunchEngine) {
        es_retain_message(message)
        nonisolated(unsafe) let client = client, message = message
        let answer = SingleAnswer()
        let respond: @Sendable (Bool) -> Void = { allowed in
            es_respond_auth_result(client, message, allowed ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false)
            es_release_message(message)
        }
        let remaining = ES.timeLeft(message.pointee.deadline)
        let delay = EndpointDeadline.fallbackDelay(remaining: remaining)
        let slotDeadline = Date().addingTimeInterval(Double(remaining / 2) / 1_000_000_000)
        let hashDeadline = DispatchTime.now() + .nanoseconds(Int(clamping: delay / 4 * 3))
        deadlineQueue.asyncAfter(deadline: .now() + .nanoseconds(Int(clamping: delay))) {
            guard answer.claim() else { return }
            respond(true)
            engine.reads.markSlow(device: device)
            ES.log.error("allowed a launch: its file was not read in time")
        }
        readQueue.async {
            guard engine.reads.acquire(device: device, until: slotDeadline) else {
                guard answer.claim() else { return }
                var unread = question
                unread.isUnread = true
                respond(answerWithoutReading(&unread, engine))
                engine.noteQuestion(unread)
                return
            }
            let decided = decide(question, hashUntil: hashDeadline, engine)
            engine.reads.release()
            guard answer.claim() else { return }
            respond(decided.allows)
            if let asked = decided.question { engine.noteQuestion(asked) }
        }
    }

    private static func decide(_ question: LaunchQuestion, hashUntil deadline: DispatchTime, _ engine: LaunchEngine) -> (allows: Bool, question: LaunchQuestion?) {
        var question = question
        let inspection = LaunchFiles.inspect(path: question.path, stamp: question.stamp, hashUntil: question.kind == .script ? deadline : nil)
        guard inspection.isSameFile else {
            question.isUnread = true
            return (answerWithoutReading(&question, engine), question)
        }
        switch inspection.quarantine {
        case .notDownloaded:
            if let stamp = question.stamp { engine.rememberUnquarantined(stamp) }
            return (true, nil)
        case .unmarkable:
            return (true, nil)
        case .unknown:
            question.isUnread = true
        case .downloaded:
            break
        }
        if question.kind == .script {
            question.sha256 = inspection.sha256
            if let sha = question.sha256, engine.policy.allowsFile(path: question.path, sha256: sha) { return (true, nil) }
        }
        return (answerWithoutReading(&question, engine), question)
    }

    private static func answerWithoutReading(_ question: inout LaunchQuestion, _ engine: LaunchEngine) -> Bool {
        question.allowedWithoutApp = !engine.isAppConnected
        return question.allowedWithoutApp
    }

    private static func noteDenied(_ message: UnsafePointer<es_message_t>, _ engine: LaunchEngine) {
        let target = message.pointee.event.exec.target.pointee
        let path = CaptureProcess.cut(ES.text(target.executable.pointee.path).value)
        engine.noteDenied({
            LaunchDenial(path: path, signingID: ES.nonEmpty(target.signing_id).map(CaptureProcess.cut), teamID: ES.nonEmpty(target.team_id).map(CaptureProcess.cut),
                         startedBy: startedBy(message), at: Date())
        }, key: path)
    }

    private static func exactPath(_ file: es_file_t) -> (value: String, isExact: Bool) {
        let text = ES.text(file.path), cut = CaptureProcess.cut(text.value)
        return (cut, text.isExact && !file.path_truncated && cut == text.value)
    }

    private static func startedBy(_ message: UnsafePointer<es_message_t>) -> String {
        CaptureProcess.cut(ES.text(message.pointee.process.pointee.executable.pointee.path).value)
    }

    private static func hex(_ hash: es_cdhash_t) -> String? {
        let bytes = withUnsafeBytes(of: hash) { Array($0) }
        guard bytes.contains(where: { $0 != 0 }) else { return nil }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func raw(_ token: es_string_token_t) -> UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(start: token.data, count: token.data == nil ? 0 : token.length)
    }
}
