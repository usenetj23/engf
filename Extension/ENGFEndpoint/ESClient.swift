import Darwin
import EndpointSecurity
import ENGFCore
import os

enum ESClient {
    private static let log = Logger(subsystem: EndpointIPC.extensionBundleID, category: "es")
    private static let safetyMargin: UInt64 = 5_000_000
    private static let timebase: mach_timebase_info_data_t = {
        var info = mach_timebase_info_data_t(); mach_timebase_info(&info); return info
    }()

    static func start(engine: CaptureAccessEngine) -> Bool {
        var client: OpaquePointer?
        let result = es_new_client(&client) { client, message in handle(client, message, engine)
        }
        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let client else {
            log.error("es_new_client failed: \(String(describing: result), privacy: .public)")
            return false
        }
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS,
              es_mute_path(client, "/dev/bpf", ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS,
              es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else {
            log.error("Could not restrict the client to /dev/bpf; not subscribing")
            es_delete_client(client)
            return false
        }
        var events = [ES_EVENT_TYPE_AUTH_OPEN]
        guard es_subscribe(client, &events, UInt32(events.count)) == ES_RETURN_SUCCESS else {
            log.error("es_subscribe failed")
            es_delete_client(client)
            return false
        }
        return true
    }

    private static func handle(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ engine: CaptureAccessEngine) {
        guard message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN else { return }
        let path = string(message.pointee.event.open.file.pointee.path)
        guard path.hasPrefix("/dev/bpf"), !hasLittleTimeLeft(message.pointee.deadline) else {
            _ = es_respond_flags_result(client, message, UInt32.max, false)
            return
        }
        let process = message.pointee.process.pointee
        let who = CaptureProcess(path: string(process.executable.pointee.path),
                                 signingID: nonEmpty(string(process.signing_id)),
                                 teamID: nonEmpty(string(process.team_id)),
                                 isPlatformBinary: process.is_platform_binary,
                                 pid: audit_token_to_pid(process.audit_token))
        let allowed = engine.decide(who) == .allow
        _ = es_respond_flags_result(client, message, allowed ? UInt32.max : 0, false)
    }

    private static func hasLittleTimeLeft(_ deadline: UInt64) -> Bool {
        let now = mach_absolute_time()
        guard deadline > now else { return true }
        let nanos = (deadline - now) * UInt64(timebase.numer) / UInt64(max(timebase.denom, 1))
        return nanos < safetyMargin
    }

    private static func string(_ token: es_string_token_t) -> String {
        guard let data = token.data, token.length > 0 else { return "" }
        return String(decoding: UnsafeRawBufferPointer(start: data, count: token.length), as: UTF8.self)
    }

    private static func nonEmpty(_ value: String) -> String? { value.isEmpty ? nil : value }
}
