import Darwin
import EndpointSecurity
import ENGFCore
import Foundation

final class FileProtectionClient: EndpointCapability {
    private static let safetyMargin: UInt64 = 5_000_000
    private static let writeFlags = FWRITE | FAPPEND | O_TRUNC
    private static let events = [
        ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_CREATE, ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_UNLINK,
        ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_LINK, ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE,
        ES_EVENT_TYPE_AUTH_EXCHANGEDATA, ES_EVENT_TYPE_AUTH_SETMODE, ES_EVENT_TYPE_AUTH_SETOWNER, ES_EVENT_TYPE_AUTH_SETFLAGS,
        ES_EVENT_TYPE_AUTH_SETACL, ES_EVENT_TYPE_AUTH_MOUNT,
    ]

    let engine: FileProtectionEngine
    private let loss: EventLossCounter
    private var client: OpaquePointer?
    private var isInverted = false

    init(engine: FileProtectionEngine, loss: EventLossCounter) { self.engine = engine; self.loss = loss }

    static func places() -> ProtectedPlaces {
        ProtectedPlaces(homes: ES.homes(),
                        extensionIDs: [FilterIPC.extensionBundleID, EndpointIPC.extensionBundleID])
    }

    var placesChanged: Bool { Self.places() != engine.currentPlaces }

    func start() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("files", loss: loss, handler: { [engine] client, message in
                ES.withProof(of: message.pointee.process.pointee, client, message, hangs: {
                    guard let change = Self.change(in: message.pointee) else { return false }
                    return engine.hangsOnProof(change.action, on: change.paths, isExact: change.isExact, by: { ES.describe(message.pointee.process.pointee, isNameProven: nil) })
                }) { client, message, isProven in Self.handle(client, message, engine, isNameProven: isProven) }
            }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
            if let client, var own = RunningProcess.auditToken(pid: getpid()) { es_mute_process(client, &own) }
        }
        guard let client else { return .failed }
        let places = Self.places()
        engine.update(places: places)
        guard es_unsubscribe_all(client) == ES_RETURN_SUCCESS, select(places, client), ES.subscribe(client, Self.events) else {
            ES.log.error("could not watch eNGF's files")
            es_unsubscribe_all(client)
            return .failed
        }
        return .running
    }

    func stop() {
        if let client { es_unsubscribe_all(client) }
    }

    private func select(_ places: ProtectedPlaces, _ client: OpaquePointer) -> Bool {
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS else { return false }
        for path in places.dataFolders + places.apps {
            guard es_mute_path(client, path, ES_MUTE_PATH_TYPE_TARGET_PREFIX) == ES_RETURN_SUCCESS else { return false }
        }
        let moves = [ES_EVENT_TYPE_AUTH_RENAME]
        for path in places.movableParents {
            guard es_mute_path_events(client, path, ES_MUTE_PATH_TYPE_TARGET_LITERAL, moves, moves.count) == ES_RETURN_SUCCESS else { return false }
        }
        if !isInverted {
            guard es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else { return false }
            isInverted = true
        }
        return true
    }

    private static func handle(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ engine: FileProtectionEngine, isNameProven: Bool?) {
        guard message.pointee.action_type == ES_ACTION_TYPE_AUTH else { return }
        var allowed = true
        if ES.timeLeft(message.pointee.deadline) >= safetyMargin, let change = change(in: message.pointee) {
            allowed = engine.allows(change.action, on: change.paths, isExact: change.isExact, by: { ES.describe(message.pointee.process.pointee, isNameProven: isNameProven) })
        }
        if message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN {
            es_respond_flags_result(client, message, allowed ? UInt32.max : 0, false)
        } else {
            es_respond_auth_result(client, message, allowed ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY, false)
        }
    }

    private struct Change {
        var action: FileAction
        var paths: [String] = []
        var isExact = true

        mutating func add(_ file: UnsafeMutablePointer<es_file_t>) {
            let path = ES.text(file.pointee.path)
            paths.append(path.value)
            if !path.isExact || file.pointee.path_truncated { isExact = false }
        }

        mutating func add(_ name: es_string_token_t, in folder: UnsafeMutablePointer<es_file_t>) {
            let path = ES.text(folder.pointee.path), name = ES.text(name)
            paths.append(path.value + "/" + name.value)
            if !path.isExact || !name.isExact || folder.pointee.path_truncated { isExact = false }
        }
    }

    private static func change(in message: es_message_t) -> Change? {
        let event = message.event
        switch message.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN:
            guard event.open.fflag & writeFlags != 0 else { return nil }
            return one(.write, event.open.file)
        case ES_EVENT_TYPE_AUTH_TRUNCATE: return one(.write, event.truncate.target)
        case ES_EVENT_TYPE_AUTH_UNLINK: return one(.delete, event.unlink.target)
        case ES_EVENT_TYPE_AUTH_SETMODE: return one(.attributes, event.setmode.target)
        case ES_EVENT_TYPE_AUTH_SETOWNER: return one(.attributes, event.setowner.target)
        case ES_EVENT_TYPE_AUTH_SETFLAGS: return one(.attributes, event.setflags.target)
        case ES_EVENT_TYPE_AUTH_SETACL: return one(.attributes, event.setacl.target)
        case ES_EVENT_TYPE_AUTH_CREATE:
            var change = Change(action: .create)
            if event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                change.add(event.create.destination.existing_file)
            } else {
                change.add(event.create.destination.new_path.filename, in: event.create.destination.new_path.dir)
            }
            return change
        case ES_EVENT_TYPE_AUTH_RENAME:
            var change = Change(action: .rename)
            change.add(event.rename.source)
            if event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                change.add(event.rename.destination.existing_file)
            } else {
                change.add(event.rename.destination.new_path.filename, in: event.rename.destination.new_path.dir)
            }
            return change
        case ES_EVENT_TYPE_AUTH_LINK:
            var change = Change(action: .link)
            change.add(event.link.source)
            change.add(event.link.target_filename, in: event.link.target_dir)
            return change
        case ES_EVENT_TYPE_AUTH_CLONE:
            var change = Change(action: .create)
            change.add(event.clone.target_name, in: event.clone.target_dir)
            return change
        case ES_EVENT_TYPE_AUTH_COPYFILE:
            var change = Change(action: .create)
            if let existing = event.copyfile.target_file { change.add(existing) }
            change.add(event.copyfile.target_name, in: event.copyfile.target_dir)
            return change
        case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
            var change = Change(action: .write)
            change.add(event.exchangedata.file1)
            change.add(event.exchangedata.file2)
            return change
        case ES_EVENT_TYPE_AUTH_MOUNT:
            var volume = event.mount.statfs.pointee
            let point = withUnsafeBytes(of: &volume.f_mntonname) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            return Change(action: .mount, paths: [point])
        default:
            return nil
        }
    }

    private static func one(_ action: FileAction, _ file: UnsafeMutablePointer<es_file_t>) -> Change {
        var change = Change(action: action)
        change.add(file)
        return change
    }
}
