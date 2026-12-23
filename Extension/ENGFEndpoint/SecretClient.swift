import Darwin
import EndpointSecurity
import ENGFCore
import Foundation

final class SecretClient: EndpointCapability {
    private static let safetyMargin: UInt64 = 5_000_000
    private static let events = [ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE, ES_EVENT_TYPE_AUTH_LINK,
                                 ES_EVENT_TYPE_AUTH_RENAME]
    private static let folderEvents = [ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE, ES_EVENT_TYPE_AUTH_RENAME]

    private let engine: SecretEngine
    private let loss: EventLossCounter
    private let publish: @Sendable (ProcessNews) -> Void
    private var client: OpaquePointer?
    private var isInverted = false

    init(engine: SecretEngine, loss: EventLossCounter, publish: @escaping @Sendable (ProcessNews) -> Void) {
        self.engine = engine; self.loss = loss; self.publish = publish
    }

    private static func places() -> SecretPlaces {
        SecretPlaces(homes: ES.homes()) { (try? FileManager.default.contentsOfDirectory(atPath: $0)) ?? [] }
    }

    var placesChanged: Bool { Self.places() != engine.currentPlaces }

    func start() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("secrets", loss: loss, handler: { [engine, publish] in Self.handle($0, $1, engine, publish) }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
        }
        guard let client else { return .failed }
        let places = Self.places()
        engine.update(places: places)
        guard es_unsubscribe_all(client) == ES_RETURN_SUCCESS, select(places, client), ES.subscribe(client, Self.events) else {
            ES.log.error("could not watch the files with passwords and keys")
            es_unsubscribe_all(client)
            return .failed
        }
        return .running
    }

    func stop() {
        if let client { es_unsubscribe_all(client) }
    }

    private func select(_ places: SecretPlaces, _ client: OpaquePointer) -> Bool {
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS else { return false }
        for path in places.prefixes {
            guard es_mute_path(client, path, ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS else { return false }
        }
        for path in places.folders {
            guard es_mute_path_events(client, path, ES_MUTE_PATH_TYPE_TARGET_LITERAL, Self.folderEvents, Self.folderEvents.count) == ES_RETURN_SUCCESS
            else { return false }
        }
        if !isInverted {
            guard es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else { return false }
            isInverted = true
        }
        return true
    }

    private static func handle(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ engine: SecretEngine,
                               _ publish: (ProcessNews) -> Void) {
        guard message.pointee.action_type == ES_ACTION_TYPE_AUTH else { return }
        var allowed = true
        if ES.timeLeft(message.pointee.deadline) >= safetyMargin, let file = source(in: message.pointee) {
            let path = ES.text(file.pointee.path), process = message.pointee.process.pointee
            let answer = engine.answer(reading: path.value, isExact: path.isExact && !file.pointee.path_truncated,
                                       takesFolder: message.pointee.event_type != ES_EVENT_TYPE_AUTH_OPEN, process: ES.key(process),
                                       by: { ES.describe(process) })
            allowed = answer.isAllowed
            if let subject = answer.watched { publish(ProcessNews(suspects: suspects(process, subject))) }
        }
        if message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN {
            es_respond_flags_result(client, message, allowed ? UInt32.max : 0, false)
        } else {
            es_respond_auth_result(client, message, allowed ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false)
        }
    }

    private static func source(in message: es_message_t) -> UnsafeMutablePointer<es_file_t>? {
        let event = message.event
        switch message.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN: return event.open.fflag & FREAD != 0 ? event.open.file : nil
        case ES_EVENT_TYPE_AUTH_CLONE: return event.clone.source
        case ES_EVENT_TYPE_AUTH_COPYFILE: return event.copyfile.source
        case ES_EVENT_TYPE_AUTH_LINK: return event.link.source
        case ES_EVENT_TYPE_AUTH_RENAME: return event.rename.source
        default: return nil
        }
    }

    private static func suspects(_ process: es_process_t, _ subject: String) -> [SuspectProcess] {
        let path = CaptureProcess.cut(ES.text(process.executable.pointee.path).value)
        let key = ES.key(process), now = Date()
        var found = [SuspectProcess(process: key, reason: .readSecret, at: now, program: path, subject: subject)]
        if process.ppid > 1, let parent = ProcessKey.read(pid: process.ppid)?.key, let program = executable(of: process.ppid), !program.contains(".app/Contents/") {
            found.append(SuspectProcess(process: parent, reason: .readSecret, at: now, program: path, subject: subject, reader: key))
        }
        return found
    }

    private static func executable(of pid: Int32) -> String? {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        return length > 0 ? String(decoding: buffer.prefix(Int(length)), as: UTF8.self) : nil
    }
}
