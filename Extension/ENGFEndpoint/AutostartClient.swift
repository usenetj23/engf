import EndpointSecurity
import ENGFCore
import Foundation

final class AutostartClient: EndpointCapability {
    private static let events = [
        ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_LINK,
        ES_EVENT_TYPE_NOTIFY_CLONE, ES_EVENT_TYPE_NOTIFY_COPYFILE, ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA, ES_EVENT_TYPE_NOTIFY_TRUNCATE,
    ]

    let engine: AutostartEngine
    private let loss: EventLossCounter
    private var client: OpaquePointer?
    private var isInverted = false

    init(engine: AutostartEngine, loss: EventLossCounter) { self.engine = engine; self.loss = loss }

    var placesChanged: Bool { AutostartPlaces(homes: ES.homes()) != engine.currentPlaces }

    func start() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("autostart", loss: loss, handler: { [engine] _, message in Self.handle(message, engine) }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
        }
        guard let client else { return .failed }
        let places = AutostartPlaces(homes: ES.homes())
        engine.update(places: places)
        engine.seedHooks(read: PropertyListFile.read(atPath:))
        guard es_unsubscribe_all(client) == ES_RETURN_SUCCESS, select(places, client), ES.subscribe(client, Self.events) else {
            ES.log.error("could not watch the places programs start from")
            es_unsubscribe_all(client)
            return .failed
        }
        return .running
    }

    func stop() {
        if let client { es_unsubscribe_all(client) }
    }

    private func select(_ places: AutostartPlaces, _ client: OpaquePointer) -> Bool {
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS else { return false }
        for path in places.files {
            guard es_mute_path(client, path, ES_MUTE_PATH_TYPE_TARGET_LITERAL) == ES_RETURN_SUCCESS else { return false }
        }
        for path in places.folders {
            guard es_mute_path(client, path, ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS else { return false }
        }
        if !isInverted {
            guard es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else { return false }
            isInverted = true
        }
        return true
    }

    private static func handle(_ message: UnsafePointer<es_message_t>, _ engine: AutostartEngine) {
        guard message.pointee.action_type == ES_ACTION_TYPE_NOTIFY, let paths = changed(in: message.pointee) else { return }
        let process = message.pointee.process.pointee
        engine.note(on: paths, by: { ES.describe(process, isNameProven: ES.isNameProven(process, version: message.pointee.version)) }, startedBy: { starter(of: message.pointee) }, read: PropertyListFile.read(atPath:))
    }

    private static func changed(in message: es_message_t) -> [String]? {
        let event = message.event
        func path(_ file: UnsafeMutablePointer<es_file_t>) -> String { ES.text(file.pointee.path).value }
        func path(_ name: es_string_token_t, in folder: UnsafeMutablePointer<es_file_t>) -> String {
            ES.text(folder.pointee.path).value + "/" + ES.text(name).value
        }
        switch message.event_type {
        case ES_EVENT_TYPE_NOTIFY_CLOSE: return event.close.modified ? [path(event.close.target)] : nil
        case ES_EVENT_TYPE_NOTIFY_CREATE:
            let create = event.create
            return [create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
                ? path(create.destination.existing_file) : path(create.destination.new_path.filename, in: create.destination.new_path.dir)]
        case ES_EVENT_TYPE_NOTIFY_RENAME:
            let rename = event.rename
            return [rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
                ? path(rename.destination.existing_file) : path(rename.destination.new_path.filename, in: rename.destination.new_path.dir)]
        case ES_EVENT_TYPE_NOTIFY_LINK: return [path(event.link.target_filename, in: event.link.target_dir)]
        case ES_EVENT_TYPE_NOTIFY_CLONE: return [path(event.clone.target_name, in: event.clone.target_dir)]
        case ES_EVENT_TYPE_NOTIFY_COPYFILE:
            return [event.copyfile.target_file.map(path) ?? path(event.copyfile.target_name, in: event.copyfile.target_dir)]
        case ES_EVENT_TYPE_NOTIFY_EXCHANGEDATA: return [path(event.exchangedata.file1), path(event.exchangedata.file2)]
        case ES_EVENT_TYPE_NOTIFY_TRUNCATE: return [path(event.truncate.target)]
        default: return nil
        }
    }

    private static func starter(of message: es_message_t) -> String? {
        message.version >= 4 ? ES.path(of: message.process.pointee.parent_audit_token) : nil
    }
}
