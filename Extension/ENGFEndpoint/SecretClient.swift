import Darwin
import EndpointSecurity
import ENGFCore
import Foundation

final class SecretClient: EndpointCapability {
    private static let safetyMargin: UInt64 = 5_000_000
    static let events = [ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE, ES_EVENT_TYPE_AUTH_LINK,
                                 ES_EVENT_TYPE_AUTH_RENAME]
    static let folderEvents = [ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE, ES_EVENT_TYPE_AUTH_RENAME]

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
            switch ES.newClient("secrets", loss: loss, handler: { [engine, publish] client, message in
                ES.withProof(of: message.pointee.process.pointee, client, message, hangs: {
                    guard let paths = Self.paths(in: message.pointee) else { return false }
                    return engine.hangsOnProof(paths, by: { ES.describe(message.pointee.process.pointee, isNameProven: nil) })
                }) { client, message, isProven in Self.handle(client, message, engine, isNameProven: isProven, publish) }
            }) {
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
                               isNameProven: Bool?, _ publish: (ProcessNews) -> Void) {
        guard message.pointee.action_type == ES_ACTION_TYPE_AUTH else { return }
        var allowed = true
        if let paths = paths(in: message.pointee) {
            let process = message.pointee.process.pointee
            let answer = engine.answer(to: paths, process: ES.key(process), by: { ES.describe(process, isNameProven: isNameProven) })
            allowed = answer.isAllowed
            if let subject = answer.watched {
                let isLate = ES.timeLeft(message.pointee.deadline) < safetyMargin
                if isLate { respond(client, message, allowed: allowed) }
                publish(ProcessNews(suspects: suspects(message.pointee, subject)))
                if isLate { return }
            }
        }
        respond(client, message, allowed: allowed)
    }

    private static func paths(in message: es_message_t) -> FileEvent<(path: String, isExact: Bool)>? {
        event(in: message)?.map { file in
            let path = ES.text(file.pointee.path)
            return (path: path.value, isExact: path.isExact && !file.pointee.path_truncated)
        }
    }

    static func respond(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, allowed: Bool) {
        if message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN {
            es_respond_flags_result(client, message, allowed ? UInt32.max : 0, false)
        } else {
            es_respond_auth_result(client, message, allowed ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false)
        }
    }

    static func event(in message: es_message_t) -> FileEvent<UnsafeMutablePointer<es_file_t>>? {
        let event = message.event
        switch message.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN: return event.open.fflag & FREAD != 0 ? .init(.read, event.open.file) : nil
        case ES_EVENT_TYPE_AUTH_CLONE: return .init(.copy, event.clone.source)
        case ES_EVENT_TYPE_AUTH_COPYFILE: return .init(.copy, event.copyfile.source)
        case ES_EVENT_TYPE_AUTH_LINK: return .init(.link, event.link.source)
        case ES_EVENT_TYPE_AUTH_RENAME:
            return .init(.move, event.rename.source,
                         replaced: event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE ? event.rename.destination.existing_file : nil)
        default: return nil
        }
    }

    static func suspects(_ message: es_message_t, _ subject: String) -> [SuspectProcess] {
        let process = message.process.pointee
        let path = CaptureProcess.cut(ES.text(process.executable.pointee.path).value)
        let key = ES.key(process), now = Date()
        var found = [SuspectProcess(process: key, reason: .readSecret, at: now, program: path, subject: subject)]
        if message.version >= 4, let parent = ProcessKey.read(pid: audit_token_to_pid(process.parent_audit_token))?.key,
           let program = ES.path(of: process.parent_audit_token), !program.contains(".app/Contents/") {
            found.append(SuspectProcess(process: parent, reason: .readSecret, at: now, program: path, subject: subject, reader: key))
        }
        return found
    }
}
