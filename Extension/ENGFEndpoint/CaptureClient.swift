import EndpointSecurity
import ENGFCore
import Foundation

final class CaptureClient: EndpointCapability {
    private static let safetyMargin: UInt64 = 5_000_000
    private static let readQueue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".read")
    private static let deadlineQueue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".deadline", qos: .userInteractive)

    private let engine: CaptureAccessEngine
    private let table: CaptureProcessTable
    private let trackerLoss: EventLossCounter
    private let opensLoss: EventLossCounter
    private var tracker: OpaquePointer?
    private var opens: OpaquePointer?

    init(engine: CaptureAccessEngine, table: CaptureProcessTable, trackerLoss: EventLossCounter, opensLoss: EventLossCounter) {
        self.engine = engine; self.table = table; self.trackerLoss = trackerLoss; self.opensLoss = opensLoss
    }

    func start() -> EndpointClientState {
        let tracking = startTracker()
        guard tracking == .running else { return tracking }
        for _ in 0..<2 { for process in RunningProcess.all() { table.learned(process) } }
        ES.log.notice("\(self.table.count, privacy: .public) running processes known")
        let state = startOpens()
        if state != .running { stop() }
        return state
    }

    func stop() {
        for client in [opens, tracker].compactMap(\.self) { es_unsubscribe_all(client) }
    }

    private func startTracker() -> EndpointClientState {
        if tracker == nil {
            switch ES.newClient("processes", loss: trackerLoss, handler: { [table] _, message in Self.track(message, table) }) {
            case .success(let new): tracker = new
            case .failure(let failure): return failure.state
            }
        }
        guard let tracker, es_unmute_all_paths(tracker) == ES_RETURN_SUCCESS,
              ES.subscribe(tracker, [ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT]) else {
            ES.log.error("could not follow processes")
            return .failed
        }
        return .running
    }

    private func startOpens() -> EndpointClientState {
        if opens == nil {
            let new: OpaquePointer
            switch ES.newClient("opens", loss: opensLoss, handler: { [engine, table] client, message in
                ES.withProof(of: message.pointee.process.pointee, client, message, hangs: {
                    let process = message.pointee.process.pointee
                    return engine.hangsOnProof(ES.describe(process, isNameProven: nil, responsibility: Self.responsibility(of: process, version: message.pointee.version, table)))
                }) { client, message, isProven in Self.handle(client, message, engine, table, isNameProven: isProven) }
            }) {
            case .success(let client): new = client
            case .failure(let failure): return failure.state
            }
            guard es_unmute_all_target_paths(new) == ES_RETURN_SUCCESS,
                  es_mute_path(new, "/dev/bpf", ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS,
                  es_invert_muting(new, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else {
                ES.log.error("could not restrict the client to /dev/bpf; not subscribing")
                es_delete_client(new)
                return .failed
            }
            opens = new
        }
        guard let opens, ES.subscribe(opens, [ES_EVENT_TYPE_AUTH_OPEN]) else {
            ES.log.error("could not subscribe to opens")
            return .failed
        }
        return .running
    }


    private static func track(_ message: UnsafePointer<es_message_t>, _ table: CaptureProcessTable) {
        let m = message.pointee
        switch m.event_type {
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            let target = m.event.exec.target.pointee
            let pid = audit_token_to_pid(target.audit_token), version = audit_token_to_pidversion(target.audit_token)
            guard let isNamed = ES.isNameProven(target, version: m.version) else { return table.replaced(pid: pid, version: version) }
            table.executed(pid: pid, version: version, as: responsible(describing: target, isNamed: isNamed))
        case ES_EVENT_TYPE_NOTIFY_FORK:
            let child = m.event.fork.child.pointee
            table.forked(child: audit_token_to_pid(child.audit_token), childVersion: audit_token_to_pidversion(child.audit_token),
                         parent: audit_token_to_pid(m.process.pointee.audit_token),
                         parentVersion: audit_token_to_pidversion(m.process.pointee.audit_token))
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            table.exited(pid: audit_token_to_pid(m.process.pointee.audit_token),
                         version: audit_token_to_pidversion(m.process.pointee.audit_token))
        default:
            break
        }
    }

    private static func responsible(describing process: es_process_t, isNamed: Bool) -> CaptureResponsible {
        let path = ES.text(process.executable.pointee.path)
        return CaptureResponsible(path: path.value, signingID: isNamed ? ES.nonEmpty(process.signing_id) : nil,
                                  teamID: isNamed ? ES.nonEmpty(process.team_id) : nil, isPlatformBinary: process.is_platform_binary,
                                  launchedByLaunchd: process.original_ppid == 1 && path.isExact,
                                  runsAsRoot: ES.isRoot(process.audit_token))
    }


    private static func handle(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ engine: CaptureAccessEngine,
                               _ table: CaptureProcessTable, isNameProven: Bool?) {
        guard message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN else { return }
        let target = ES.text(message.pointee.event.open.file.pointee.path)
        guard target.isExact, target.value.hasPrefix("/dev/bpf"), ES.timeLeft(message.pointee.deadline) >= safetyMargin else {
            _ = es_respond_flags_result(client, message, UInt32.max, false)
            return
        }
        let process = message.pointee.process.pointee
        let who = ES.describe(process, isNameProven: isNameProven, responsibility: responsibility(of: process, version: message.pointee.version, table))
        if message.pointee.version >= 4, engine.needsResponsible(who) {
            return decideLater(client, message, who, responsible: audit_token_to_pid(process.responsible_audit_token),
                               version: audit_token_to_pidversion(process.responsible_audit_token), engine, table)
        }
        let allowed = engine.decide(who) == .allow
        _ = es_respond_flags_result(client, message, allowed ? UInt32.max : 0, false)
    }

    private static func decideLater(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ process: CaptureProcess,
                                    responsible pid: Int32, version: Int32, _ engine: CaptureAccessEngine,
                                    _ table: CaptureProcessTable) {
        es_retain_message(message)
        nonisolated(unsafe) let client = client, message = message
        let answer = SingleAnswer()
        let respond: @Sendable (Bool) -> Void = { allowed in
            _ = es_respond_flags_result(client, message, allowed ? UInt32.max : 0, false)
            es_release_message(message)
        }
        let decide: @Sendable (CaptureResponsible?) -> Void = { responsible in
            var process = process
            process.responsibility = responsible.map(CaptureResponsibility.other) ?? .unknown
            respond(engine.decide(process) == .allow)
        }
        let delay = EndpointDeadline.fallbackDelay(remaining: ES.timeLeft(message.pointee.deadline))
        deadlineQueue.asyncAfter(deadline: .now() + .nanoseconds(Int(clamping: delay))) {
            guard answer.claim() else { return }
            respond(true)
            ES.log.error("allowed an open: its responsible process was not read in time")
        }
        readQueue.async {
            let running = RunningProcess.read(pid: pid)
            if let running { table.learned(running) }
            let found = table.lookup(pid: pid, version: version)
            guard answer.claim() else { return }
            guard found == nil, let running, running.version == version, let names = running.unchecked else { return decide(found) }
            guard engine.hangsOnProof(process, responsible: names) else { return decide(names.program) }
            let left = EndpointDeadline.fallbackDelay(remaining: ES.timeLeft(message.pointee.deadline))
            SignatureReads.shared.prove(path: names.named.path, hash: names.codeHash, within: left) { proof in
                if !proof.isRead { ES.log.error("the signature of a starter was not read (\(String(describing: proof), privacy: .public)): its names count for nothing") }
                decide(proof == .proven ? names.named : names.program)
            }
        }
    }

    private static func responsibility(of process: es_process_t, version: UInt32, _ table: CaptureProcessTable) -> CaptureResponsibility {
        guard version >= 4 else { return .unknown }
        let own = process.audit_token, responsible = process.responsible_audit_token
        let pid = audit_token_to_pid(responsible), pidVersion = audit_token_to_pidversion(responsible)
        if pid == audit_token_to_pid(own), pidVersion == audit_token_to_pidversion(own) { return .itself }
        return table.lookup(pid: pid, version: pidVersion).map(CaptureResponsibility.other) ?? .unknown
    }
}
