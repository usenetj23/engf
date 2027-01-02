import Darwin
import EndpointSecurity
import ENGFCore
import Foundation

final class EnvFileClient: EndpointCapability, @unchecked Sendable {
    private static let safetyMargin: UInt64 = 5_000_000, folderMargin: UInt64 = 250_000_000

    private let engine: EnvFileEngine
    private let loss: EventLossCounter
    private let publish: @Sendable (ProcessNews) -> Void
    private lazy var keeper = EnvFileKeeper(engine: engine, onSearch: { [engine] tally in
        ES.log.info("searched \(tally.folders, privacy: .public) folders for .env files in \(tally.seconds, privacy: .public) s, found \(tally.found, privacy: .public), watching \(engine.paths().count, privacy: .public), cut short \(tally.isCut, privacy: .public), some left out \(engine.missesFiles, privacy: .public)")
    }, onChange: { [weak self] in self?.select() })
    private let lock = NSLock()
    private var client: OpaquePointer?
    private var files = Set<[UInt8]>(), folders = Set<[UInt8]>(), wholeHomes = Set<[UInt8]>()
    private static let copyEvents = [ES_EVENT_TYPE_AUTH_CLONE, ES_EVENT_TYPE_AUTH_COPYFILE]
    private var homes: [String] = []

    init(engine: EnvFileEngine, loss: EventLossCounter, publish: @escaping @Sendable (ProcessNews) -> Void) {
        self.engine = engine; self.loss = loss; self.publish = publish
        _ = keeper
    }

    var placesChanged: Bool { ES.homes() != homes }

    func start() -> EndpointClientState {
        let isNew = lock.withLock { client == nil }
        if isNew {
            switch ES.newClient("env files", loss: loss, handler: { [weak self] client, message in
                ES.withProof(of: message.pointee.process.pointee, client, message, hangs: {
                    guard let self, let event = SecretClient.event(in: message.pointee) else { return false }
                    return Self.uses(event, message.pointee).contains { file, use in
                        !file.pointee.path_truncated && self.engine.hangsOnProof(use, reading: ES.text(file.pointee.path).value, file.pointee.stat,
                                                                                 by: { ES.describe(message.pointee.process.pointee, isNameProven: nil) })
                    }
                }) { [weak self] client, message, isProven in Self.handle(client, message, self, isNameProven: isProven) }
            }) {
            case .success(let new):
                if var own = RunningProcess.auditToken(pid: getpid()) { es_mute_process(new, &own) }
                guard es_unmute_all_target_paths(new) == ES_RETURN_SUCCESS,
                      es_invert_muting(new, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else {
                    ES.log.error("could not limit the client for .env files")
                    es_delete_client(new)
                    return .failed
                }
                lock.withLock { client = new }
            case .failure(let failure): return failure.state
            }
        }
        guard let client = lock.withLock({ client }), ES.subscribe(client, SecretClient.events) else {
            ES.log.error("could not watch .env files")
            stop()
            return .failed
        }
        if !EnvFileKeeper.setMountsOnAccess(false) { ES.log.error("macOS may mount volumes while eNGF looks for .env files") }
        homes = ES.homes()
        keeper.start(homes: homes)
        return .running
    }

    func stop() {
        if let client = lock.withLock({ client }) { es_unsubscribe_all(client) }
        keeper.stop()
        _ = EnvFileKeeper.setMountsOnAccess(true)
        homes = []
    }

    private func select() {
        lock.withLock {
            guard let client else { return }
            let wanted = (files: Self.bytes(engine.paths()), folders: Self.bytes(engine.folders()), homes: Self.bytes(engine.homesWithFiles))
            for path in files.subtracting(wanted.files) where es_unmute_path(client, Self.text(path), ES_MUTE_PATH_TYPE_TARGET_LITERAL) == ES_RETURN_SUCCESS {
                files.remove(path)
            }
            for path in folders.subtracting(wanted.folders) where Self.ignore(path, SecretClient.folderEvents, client) { folders.remove(path) }
            for path in wholeHomes.subtracting(wanted.homes) where Self.ignore(path, Self.copyEvents, client) { wholeHomes.remove(path) }
            for path in wanted.files.subtracting(files) { watch(file: path, client) }
            for path in wanted.folders.subtracting(folders) { watch(folder: path, client) }
            for path in wanted.homes.subtracting(wholeHomes) where Self.watch(path, Self.copyEvents, client) { wholeHomes.insert(path) }
            if files != wanted.files || folders != wanted.folders || wholeHomes != wanted.homes { ES.log.error("the kernel did not take every .env file to watch") }
        }
    }

    private func select(in places: [String], before deadline: UInt64) -> Bool {
        let left = ES.timeLeft(deadline)
        guard left > Self.safetyMargin, lock.lock(before: Date(timeIntervalSinceNow: Double(left - Self.safetyMargin) / 1e9)) else { return false }
        defer { lock.unlock() }
        guard let client else { return true }
        for place in places {
            for path in Self.bytes(engine.paths(in: place)).subtracting(files) {
                guard ES.timeLeft(deadline) > Self.safetyMargin else { return false }
                watch(file: path, client)
            }
            for path in Self.bytes(engine.folders(in: place)).subtracting(folders) {
                guard ES.timeLeft(deadline) > Self.safetyMargin else { return false }
                watch(folder: path, client)
            }
        }
        return true
    }

    private func watch(file path: [UInt8], _ client: OpaquePointer) {
        if es_mute_path(client, Self.text(path), ES_MUTE_PATH_TYPE_TARGET_LITERAL) == ES_RETURN_SUCCESS { files.insert(path) }
    }
    private func watch(folder path: [UInt8], _ client: OpaquePointer) {
        if Self.watch(path, SecretClient.folderEvents, client) { folders.insert(path) }
    }

    private static func watch(_ path: [UInt8], _ events: [es_event_type_t], _ client: OpaquePointer) -> Bool {
        es_mute_path_events(client, text(path), ES_MUTE_PATH_TYPE_TARGET_LITERAL, events, events.count) == ES_RETURN_SUCCESS
    }
    private static func ignore(_ path: [UInt8], _ events: [es_event_type_t], _ client: OpaquePointer) -> Bool {
        es_unmute_path_events(client, text(path), ES_MUTE_PATH_TYPE_TARGET_LITERAL, events, events.count) == ES_RETURN_SUCCESS
    }
    private static func bytes(_ paths: [String]) -> Set<[UInt8]> { Set(paths.map { Array($0.utf8) }) }
    private static func text(_ path: [UInt8]) -> String { String(decoding: path, as: UTF8.self) }

    private static func handle(_ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, _ this: EnvFileClient?, isNameProven: Bool?) {
        guard message.pointee.action_type == ES_ACTION_TYPE_AUTH else { return }
        guard let this, let event = SecretClient.event(in: message.pointee) else { return SecretClient.respond(client, message, allowed: true) }
        let isFolder = [event.file, event.replaced].contains { $0.map { $0.pointee.stat.st_mode & S_IFMT == S_IFDIR } ?? false }
        guard !isFolder || ES.timeLeft(message.pointee.deadline) >= folderMargin else {
            let isRefused = this.engine.isEnforcing
            SecretClient.respond(client, message, allowed: !isRefused)
            ES.log.error("no time left to look through a folder with .env files, refused \(isRefused, privacy: .public)")
            return
        }
        let (allowed, followed) = this.answer(event, message.pointee, isNameProven: isNameProven)
        let isDone = followed.isEmpty || this.select(in: followed, before: message.pointee.deadline)
        SecretClient.respond(client, message, allowed: allowed)
        if !isDone {
            ES.log.error("a moved folder with .env files is watched late")
            DispatchQueue.global(qos: .userInitiated).async { this.select() }
        }
    }

    private func answer(_ event: FileEvent<UnsafeMutablePointer<es_file_t>>, _ message: es_message_t, isNameProven: Bool?) -> (isAllowed: Bool, followed: [String]) {
        let process = message.process.pointee
        var isAllowed = true, followed: [String] = []
        for (file, use) in Self.uses(event, message) where !file.pointee.path_truncated {
            let path = ES.text(file.pointee.path).value
            let answer = engine.answer(use, reading: path, file.pointee.stat, process: ES.key(process), by: { ES.describe(process, isNameProven: isNameProven) },
                                       startedBy: { message.version >= 4 ? ES.path(of: process.parent_audit_token) : nil })
            if !answer.isAllowed { isAllowed = false }
            if let subject = answer.watched { publish(ProcessNews(suspects: SecretClient.suspects(message, subject))) }
            if answer.isStale { keeper.recheck(path) }
            if answer.isFollowed, let new = use.newPath {
                followed.append(new)
                keeper.moved(path, to: new)
            }
        }
        return (isAllowed, followed)
    }

    private static func uses(_ event: FileEvent<UnsafeMutablePointer<es_file_t>>, _ message: es_message_t) -> [(UnsafeMutablePointer<es_file_t>, EnvFileEngine.Use)] {
        switch event.act {
        case .read: return [(event.file, .read)]
        case .copy, .link: return [(event.file, .copy)]
        case .move:
            let moved = (event.file, EnvFileEngine.Use.move(to: destination(of: message.event.rename)))
            return [moved] + (event.replaced.map { [($0, .replace(by: exactPath(event.file)))] } ?? [])
        }
    }

    private static func exactPath(_ file: UnsafeMutablePointer<es_file_t>) -> String? {
        let path = ES.text(file.pointee.path)
        return path.isExact && !file.pointee.path_truncated ? path.value : nil
    }

    private static func destination(of rename: es_event_rename_t) -> String? {
        guard rename.destination_type == ES_DESTINATION_TYPE_NEW_PATH else { return exactPath(rename.destination.existing_file) }
        let new = rename.destination.new_path, name = ES.text(new.filename)
        return name.isExact ? exactPath(new.dir).map { $0 + "/" + name.value } : nil
    }
}
