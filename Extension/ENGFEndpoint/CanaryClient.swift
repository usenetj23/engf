import Darwin
import EndpointSecurity
import ENGFCore
import Foundation

final class CanaryClient: EndpointCapability {
    private static let events = [
        ES_EVENT_TYPE_NOTIFY_WRITE, ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_TRUNCATE, ES_EVENT_TYPE_NOTIFY_UNLINK,
        ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA, ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_COPYFILE,
        ES_EVENT_TYPE_NOTIFY_LINK,
    ]

    let engine: CanaryEngine
    private let loss: EventLossCounter
    private var client: OpaquePointer?
    private var isInverted = false

    init(engine: CanaryEngine, loss: EventLossCounter) { self.engine = engine; self.loss = loss }

    private func places() -> CanaryPlaces {
        let canaries = engine.config.canaryPaths.compactMap { path -> String? in
            let url = URL(fileURLWithPath: path)
            guard let folder = realpath(url.deletingLastPathComponent().path, nil) else { return nil }
            defer { free(folder) }
            return String(cString: folder) + "/" + url.lastPathComponent
        }
        return CanaryPlaces(homes: ES.homes(), canaries: canaries)
    }

    var placesChanged: Bool { places() != engine.currentPlaces }

    func start() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("canaries", loss: loss, handler: { [engine] _, message in
                ES.withProof(notified: message, hangs: { engine.hangsOnProof(ES.describe(message.pointee.process.pointee, isNameProven: nil)) }) { [at = Date()] in
                    Self.handle($0, engine, isNameProven: $1, at)
                }
            }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
        }
        guard let client else { return .failed }
        let places = places()
        engine.update(places: places)
        guard es_unsubscribe_all(client) == ES_RETURN_SUCCESS, select(places, client), ES.subscribe(client, Self.events) else {
            ES.log.error("could not watch the canary files")
            es_unsubscribe_all(client)
            return .failed
        }
        return .running
    }

    func stop() {
        if let client { es_unsubscribe_all(client) }
    }

    private func select(_ places: CanaryPlaces, _ client: OpaquePointer) -> Bool {
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS else { return false }
        for path in places.paths {
            guard es_mute_path(client, path, ES_MUTE_PATH_TYPE_TARGET_LITERAL) == ES_RETURN_SUCCESS else { return false }
        }
        if !isInverted {
            guard es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else { return false }
            isInverted = true
        }
        return true
    }

    private static func handle(_ message: UnsafePointer<es_message_t>, _ engine: CanaryEngine, isNameProven: Bool?, _ now: Date) {
        guard message.pointee.action_type == ES_ACTION_TYPE_NOTIFY, let change = change(in: message.pointee) else { return }
        engine.note(change.action, on: change.paths, by: { ES.describe(message.pointee.process.pointee, isNameProven: isNameProven) }, at: now)
    }

    private static func change(in message: es_message_t) -> (action: FileAction, paths: [String])? {
        let event = message.event
        func path(_ file: UnsafeMutablePointer<es_file_t>) -> String { ES.text(file.pointee.path).value }
        func path(_ name: es_string_token_t, in folder: UnsafeMutablePointer<es_file_t>) -> String {
            ES.text(folder.pointee.path).value + "/" + ES.text(name).value
        }
        switch message.event_type {
        case ES_EVENT_TYPE_NOTIFY_WRITE: return (.write, [path(event.write.target)])
        case ES_EVENT_TYPE_NOTIFY_CLOSE: return event.close.modified ? (.write, [path(event.close.target)]) : nil
        case ES_EVENT_TYPE_NOTIFY_TRUNCATE: return (.write, [path(event.truncate.target)])
        case ES_EVENT_TYPE_NOTIFY_UNLINK: return (.delete, [path(event.unlink.target)])
        case ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA: return (.write, [path(event.exchangedata.file1), path(event.exchangedata.file2)])
        case ES_EVENT_TYPE_NOTIFY_RENAME:
            let rename = event.rename
            let destination = rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
                ? path(rename.destination.existing_file) : path(rename.destination.new_path.filename, in: rename.destination.new_path.dir)
            return (.rename, [path(rename.source), destination])
        case ES_EVENT_TYPE_NOTIFY_CREATE:
            guard event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE else { return nil }
            return (.create, [path(event.create.destination.existing_file)])
        case ES_EVENT_TYPE_NOTIFY_LINK:
            return (.link, [path(event.link.source)])
        case ES_EVENT_TYPE_NOTIFY_COPYFILE:
            guard let existing = event.copyfile.target_file else { return nil }
            return (.create, [path(existing)])
        default:
            return nil
        }
    }
}
