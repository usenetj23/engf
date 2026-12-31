import Darwin
import EndpointSecurity
import ENGFCore
import Foundation

final class EncryptionClient: EndpointCapability {
    private static let events = [ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_UNLINK]

    private let engine: EncryptionEngine
    private let loss: EventLossCounter
    private var client: OpaquePointer?
    private var isInverted = false

    init(engine: EncryptionEngine, loss: EventLossCounter) { self.engine = engine; self.loss = loss }

    var placesChanged: Bool { EncryptionPlaces(homes: ES.homes()) != engine.currentPlaces }

    func start() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("encryption", loss: loss, handler: { [engine] _, message in
                ES.withProof(notified: message, hangs: { engine.hangsOnProof(ES.describe(message.pointee.process.pointee, isNameProven: nil)) }) { [at = Date()] in
                    Self.handle($0.pointee, engine, isNameProven: $1, at)
                }
            }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
        }
        guard let client else { return .failed }
        let places = EncryptionPlaces(homes: ES.homes())
        engine.update(places: places)
        guard es_unsubscribe_all(client) == ES_RETURN_SUCCESS, select(places, client), ES.subscribe(client, Self.events) else {
            ES.log.error("could not watch the folders of the users")
            es_unsubscribe_all(client)
            return .failed
        }
        return .running
    }

    func stop() {
        if let client { es_unsubscribe_all(client) }
    }

    private func select(_ places: EncryptionPlaces, _ client: OpaquePointer) -> Bool {
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS else { return false }
        for prefix in places.prefixes {
            guard es_mute_path(client, prefix, ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS else { return false }
        }
        if !isInverted {
            guard es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else { return false }
            isInverted = true
        }
        return true
    }

    private static func handle(_ message: es_message_t, _ engine: EncryptionEngine, isNameProven: Bool?, _ now: Date) {
        let actor = { Self.actor(message.process.pointee, isNameProven: isNameProven) }, event = message.event
        switch message.event_type {
        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            guard event.close.modified else { return }
            engine.note(.written, of: file(event.close.target), by: actor, at: now)
        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            engine.note(.removed, of: file(event.unlink.target), by: actor, at: now)
        case ES_EVENT_TYPE_NOTIFY_RENAME:
            let rename = event.rename
            var moved = file(rename.source)
            if rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                let replaced = file(rename.destination.existing_file)
                engine.note(.removed, of: replaced, by: actor, at: now)
                moved.path = replaced.path
            } else {
                moved.path = ES.text(rename.destination.new_path.dir.pointee.path).value + "/" + ES.text(rename.destination.new_path.filename).value
            }
            if moved.isJustWritten(at: now) { engine.note(.written, of: moved, by: actor, at: now) }
        default:
            return
        }
    }

    private static func file(_ file: UnsafeMutablePointer<es_file_t>) -> WatchedFile {
        WatchedFile(path: ES.text(file.pointee.path).value, file.pointee.stat)
    }

    private static func actor(_ process: es_process_t, isNameProven: Bool?) -> EncryptionEngine.Actor {
        let token = process.audit_token
        return EncryptionEngine.Actor(execution: ProcessExecution(pid: audit_token_to_pid(token), version: audit_token_to_pidversion(token)),
                                      realUser: audit_token_to_ruid(token), effectiveUser: audit_token_to_euid(token),
                                      process: ES.describe(process, isNameProven: isNameProven))
    }
}
