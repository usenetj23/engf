import ENGFRust
import Foundation

public struct SecretStore: Sendable, Hashable {
    let number: UInt32
    public let title: String
}

public struct SecretPlaces: Sendable, Equatable {
    final class Handle: @unchecked Sendable {
        let pointer: OpaquePointer?
        init(_ wire: RuleWire) { pointer = wire.read(engf_secrets_new) }
        deinit { engf_secrets_free(pointer) }
        func list(_ which: UInt8) -> [String] { WireReader.texts(WireReader.filled { engf_secrets_list(pointer, which, $0, $1) }) }
    }

    let handle: Handle
    private let titles: [String]
    public let prefixes: [String]
    public let folders: [String]

    public init(homes: [String], children: (String) -> [String]) {
        let asked = RuleWire.written { $0.list(homes) { $0.exactText($1) } }
        let profiles = WireReader.texts(asked.read { homes, length in WireReader.filled { engf_secrets_profile_folders(homes, length, $0, $1) } })
            .map { (folder: $0, names: children($0)) }.filter { !$0.names.isEmpty }
        func places(_ write: (inout RuleWire, String) -> Void) -> Handle {
            Handle(RuleWire.written { wire in
                wire.list(homes, write)
                wire.list(profiles) { write(&$0, $1.folder); $0.list($1.names, write) }
            })
        }
        let listed = places { $0.exactText($1) }
        handle = places { $0.text($1) }
        titles = listed.list(0)
        prefixes = listed.list(1)
        folders = listed.list(2)
    }

    public static func == (a: SecretPlaces, b: SecretPlaces) -> Bool { a.titles == b.titles && a.prefixes == b.prefixes && a.folders == b.folders }

    func store(at path: String, takesFolder: Bool, isExact: Bool = true) -> SecretStore? {
        let number = RuleWire.composed(path).withContiguousStorageIfAvailable { engf_secrets_find(handle.pointer, $0.baseAddress, $0.count, takesFolder, isExact) }
        guard let number, titles.indices.contains(Int(number)) else { return nil }
        return SecretStore(number: number, title: titles[Int(number)])
    }
}

public struct SecretReadEvent: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var process: CaptureProcess
    public var subject: String
    public var path: String
    public var denied: Bool
    public var at: Date
    public var place: String?
    public var startedBy: String?
    public var isTaken: Bool?

    public init(id: UUID = UUID(), process: CaptureProcess, subject: String, path: String, denied: Bool, at: Date, place: String? = nil, startedBy: String? = nil,
                isTaken: Bool? = nil) {
        self.id = id; self.process = process; self.subject = subject; self.path = path; self.denied = denied; self.at = at
        self.place = place; self.startedBy = startedBy; self.isTaken = isTaken
    }
}

public final class SecretEngine: @unchecked Sendable {
    public struct Answer: Sendable, Hashable {
        public var isAllowed: Bool
        public var watched: String?
    }

    public static let reportInterval: TimeInterval = 60
    private static let free = Answer(isAllowed: true, watched: nil)

    private let lock = NSLock()
    private var policy: AccessPolicy
    private var places: SecretPlaces
    private let reported = RecentReports(interval: reportInterval), watched = RecentReports(interval: reportInterval)
    private var reports = ReportQueue<SecretReadEvent>()

    public init(config: CaptureAccessConfig, places: SecretPlaces) { policy = AccessPolicy(config); self.places = places }

    public func update(config: CaptureAccessConfig) {
        let policy = AccessPolicy(config)
        lock.withLock { self.policy = policy }
    }
    public func update(places: SecretPlaces) { lock.withLock { self.places = places } }
    public var currentPlaces: SecretPlaces { lock.withLock { places } }
    public func drain() -> [SecretReadEvent] { lock.withLock { reports.drain() } }
    public var dropped: Int { lock.withLock { reports.dropped } }

    public func answer(to event: FileEvent<(path: String, isExact: Bool)>, process key: ProcessKey, by process: () -> CaptureProcess, at now: Date = Date()) -> Answer {
        answer(reading: event.file.path, isExact: event.file.isExact, takesFolder: event.act != .read, process: key, by: process, at: now)
    }

    public func hangsOnProof(_ event: FileEvent<(path: String, isExact: Bool)>, by process: () -> CaptureProcess) -> Bool {
        lock.withLock {
            guard policy.config.secretsMode != .off,
                  let store = places.store(at: event.file.path, takesFolder: event.act != .read, isExact: event.file.isExact) else { return false }
            return process().hangsOnProof { policy.allows($0, reading: store, of: places) }
        }
    }

    public func answer(reading path: String, isExact: Bool, takesFolder: Bool, process key: ProcessKey, by process: () -> CaptureProcess,
                       at now: Date = Date()) -> Answer {
        lock.withLock {
            guard policy.config.secretsMode != .off, let store = places.store(at: path, takesFolder: takesFolder, isExact: isExact) else { return Self.free }
            let process = process()
            if policy.allows(process, reading: store, of: places) { return Self.free }
            let denies = policy.config.secretsMode == .enforce
            if reported.isDue(process.key + "|" + store.title, at: now) {
                reports.append(SecretReadEvent(process: process.reported, subject: store.title, path: CaptureProcess.cut(path), denied: denies, at: now))
            }
            let isWatched = !denies && policy.config.asksAfterSecretRead && watched.isDue("\(key.pid)|\(key.seconds)|\(key.microseconds)|\(store.title)", at: now)
            return Answer(isAllowed: !denies, watched: isWatched ? store.title : nil)
        }
    }
}
