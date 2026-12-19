import Darwin
import EndpointSecurity
import ENGFCore
import os
import Security

enum ESClient {
    private static let log = Logger(subsystem: EndpointIPC.extensionBundleID, category: "es")
    private static let safetyMargin: UInt64 = 5_000_000
    private static let hardenedRuntimeFlag = SecCodeSignatureFlags.runtime.rawValue
    private static let timebase: mach_timebase_info_data_t = {
        var info = mach_timebase_info_data_t(); mach_timebase_info(&info); return info
    }()

    static func start(engine: CaptureAccessEngine, table: CaptureProcessTable) -> EndpointClientState {
        var tracker: OpaquePointer?
        let trackerResult = es_new_client(&tracker) { _, message in track(message, table) }
        guard trackerResult == ES_NEW_CLIENT_RESULT_SUCCESS, let tracker else {
            log.error("es_new_client (processes) failed: \(String(describing: trackerResult), privacy: .public)")
            return EndpointClientState(newClientResult: trackerResult.rawValue)
        }
        guard es_unmute_all_paths(tracker) == ES_RETURN_SUCCESS else {
            log.error("es_unmute_all_paths (processes) failed")
            es_delete_client(tracker)
            return .failed
        }
        var lifecycle = [ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT]
        guard es_subscribe(tracker, &lifecycle, UInt32(lifecycle.count)) == ES_RETURN_SUCCESS else {
            log.error("es_subscribe (processes) failed")
            es_delete_client(tracker)
            return .failed
        }
        let state = startAuthorizer(engine: engine, table: table)
        if state != .running { es_delete_client(tracker) }
        return state
    }

    private static func startAuthorizer(engine: CaptureAccessEngine, table: CaptureProcessTable) -> EndpointClientState {
        var client: OpaquePointer?
        let result = es_new_client(&client) { client, message in handle(client, message, engine, table) }
        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let client else {
            log.error("es_new_client failed: \(String(describing: result), privacy: .public)")
            return EndpointClientState(newClientResult: result.rawValue)
        }
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS,
              es_mute_path(client, "/dev/bpf", ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS,
              es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else {
            log.error("Could not restrict the client to /dev/bpf; not subscribing")
            es_delete_client(client)
            return .failed
        }
        var events = [ES_EVENT_TYPE_AUTH_OPEN]
        guard es_subscribe(client, &events, UInt32(events.count)) == ES_RETURN_SUCCESS else {
            log.error("es_subscribe failed")
            es_delete_client(client)
            return .failed
        }
        return .running
    }


    private static func track(_ message: UnsafePointer<es_message_t>, _ table: CaptureProcessTable) {
        let m = message.pointee
        switch m.event_type {
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            let target = m.event.exec.target.pointee
            table.executed(pid: audit_token_to_pid(target.audit_token), version: audit_token_to_pidversion(target.audit_token),
                           as: responsible(describing: target))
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

    private static func responsible(describing process: es_process_t) -> CaptureResponsible {
        let path = text(process.executable.pointee.path)
        return CaptureResponsible(path: path.value, signingID: nonEmpty(text(process.signing_id).value),
                                  teamID: nonEmpty(text(process.team_id).value), isPlatformBinary: process.is_platform_binary,
                                  launchedByLaunchd: process.original_ppid == 1 && path.isExact,
                                  runsAsRoot: isRoot(process.audit_token))
    }


    private static func handle(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ engine: CaptureAccessEngine,
                               _ table: CaptureProcessTable) {
        guard message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN else { return }
        let target = text(message.pointee.event.open.file.pointee.path)
        guard target.isExact, target.value.hasPrefix("/dev/bpf"), !hasLittleTimeLeft(message.pointee.deadline) else {
            _ = es_respond_flags_result(client, message, UInt32.max, false)
            return
        }
        let process = message.pointee.process.pointee
        let path = text(process.executable.pointee.path)
        let who = CaptureProcess(path: path.value,
                                 signingID: nonEmpty(text(process.signing_id).value),
                                 teamID: nonEmpty(text(process.team_id).value),
                                 isPlatformBinary: process.is_platform_binary,
                                 pid: audit_token_to_pid(process.audit_token),
                                 isHardenedRuntime: process.codesigning_flags & hardenedRuntimeFlag != 0,
                                 launchedByLaunchd: process.original_ppid == 1,
                                 runsAsRoot: isRoot(process.audit_token),
                                 responsibility: responsibility(of: process, version: message.pointee.version, table),
                                 pathIsExact: path.isExact)
        let allowed = engine.decide(who) == .allow
        _ = es_respond_flags_result(client, message, allowed ? UInt32.max : 0, false)
    }

    private static func responsibility(of process: es_process_t, version: UInt32, _ table: CaptureProcessTable) -> CaptureResponsibility {
        guard version >= 4 else { return .unknown }
        let own = process.audit_token, responsible = process.responsible_audit_token
        let pid = audit_token_to_pid(responsible), pidVersion = audit_token_to_pidversion(responsible)
        if pid == audit_token_to_pid(own), pidVersion == audit_token_to_pidversion(own) { return .itself }
        return table.lookup(pid: pid, version: pidVersion).map(CaptureResponsibility.other) ?? .unknown
    }

    private static func hasLittleTimeLeft(_ deadline: UInt64) -> Bool {
        let now = mach_absolute_time()
        guard deadline > now else { return true }
        let nanos = (deadline - now) * UInt64(timebase.numer) / UInt64(max(timebase.denom, 1))
        return nanos < safetyMargin
    }

    private static func text(_ token: es_string_token_t) -> (value: String, isExact: Bool) {
        guard let data = token.data, token.length > 0 else { return ("", true) }
        let bytes = UnsafeRawBufferPointer(start: data, count: token.length)
        if let exact = String(validating: bytes, as: UTF8.self) { return (exact, true) }
        return (String(decoding: bytes, as: UTF8.self), false)
    }

    private static func isRoot(_ token: audit_token_t) -> Bool {
        audit_token_to_euid(token) == 0 && audit_token_to_ruid(token) == 0
    }

    private static func nonEmpty(_ value: String) -> String? { value.isEmpty ? nil : value }
}
