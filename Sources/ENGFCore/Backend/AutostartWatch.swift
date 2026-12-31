import ENGFRust
import Foundation

public enum AutostartPlace: String, Sendable, Codable, Hashable, CaseIterable {
    case shellStartup, cronTable, loginHook, logoutHook

    public var title: String {
        switch self {
        case .shellStartup: stored("shell startup file")
        case .cronTable: stored("cron table")
        case .loginHook: stored("login hook")
        case .logoutHook: stored("logout hook")
        }
    }
}

public struct AutostartPlaces: Sendable, Equatable {
    enum Found: Equatable { case shell, cron, hooks }

    private final class Handle: @unchecked Sendable {
        let pointer: OpaquePointer?
        init(_ wire: RuleWire) { pointer = wire.read(engf_autostart_new) }
        deinit { engf_autostart_free(pointer) }
        func list(_ which: UInt8) -> [String] { WireReader.texts(WireReader.filled { engf_autostart_list(pointer, which, $0, $1) }) }
    }

    private let handle: Handle
    public let files: [String]
    public let folders: [String]

    public init(homes: [String]) {
        let listed = Handle(RuleWire.written { $0.list(homes) { $0.exactText($1) } })
        handle = Handle(RuleWire.written { $0.list(homes) { $0.text($1) } })
        files = listed.list(0)
        folders = listed.list(1)
    }

    public static func == (a: AutostartPlaces, b: AutostartPlaces) -> Bool { a.files == b.files && a.folders == b.folders }

    func find(_ paths: [String]) -> (path: String, found: Found)? {
        let code = RuleWire.written { $0.list(paths) { $0.text($1) } }.read { engf_autostart_find(handle.pointer, $0, $1) }
        let index = Int(code >> 8)
        guard code != UInt32.max, paths.indices.contains(index) else { return nil }
        let found: Found? = switch code & 0xFF { case 0: .shell; case 1: .cron; case 2: .hooks; default: nil }
        return found.map { (paths[index], $0) }
    }
}

struct LoginHooks {
    static let keys: [(key: String, place: AutostartPlace)] = [("LoginHook", .loginHook), ("LogoutHook", .logoutHook)]
    private var seen: [String: [String: String]] = [:]

    mutating func changes(at path: String, in list: [String: Any]?) -> [AutostartPlace] {
        let now = Dictionary(uniqueKeysWithValues: Self.keys.compactMap { entry in (list?[entry.key] as? String).map { (entry.key, $0) } })
        defer { seen[path] = now }
        return Self.keys.filter { now[$0.key] != nil && now[$0.key] != seen[path]?[$0.key] }.map(\.place)
    }
}

public struct AutostartEvent: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var process: CaptureProcess
    public var startedBy: String?
    public var place: AutostartPlace
    public var path: String
    public var at: Date
    public var bySystemDaemon: Bool?

    public init(id: UUID = UUID(), process: CaptureProcess, startedBy: String? = nil, place: AutostartPlace, path: String, at: Date,
                bySystemDaemon: Bool? = nil) {
        self.id = id; self.process = process; self.startedBy = startedBy; self.place = place; self.path = path; self.at = at
        self.bySystemDaemon = bySystemDaemon
    }

    var isPlausible: Bool {
        EndpointIPC.isPlausible(process) && !path.isEmpty && path.utf8.count <= EndpointIPC.maximumPathLength
            && (startedBy?.utf8.count ?? 0) <= EndpointIPC.maximumPathLength
    }
}

public final class AutostartEngine: @unchecked Sendable {
    public static let reportInterval: TimeInterval = 60

    private let lock = NSLock()
    private var isWatching: Bool
    private var places: AutostartPlaces
    private var hooks = LoginHooks()
    private let recent = RecentReports(interval: reportInterval)
    private var reports = ReportQueue<AutostartEvent>()

    public init(config: CaptureAccessConfig, places: AutostartPlaces) { isWatching = config.watchesAutostart; self.places = places }

    public func update(config: CaptureAccessConfig) { lock.withLock { isWatching = config.watchesAutostart } }
    public func update(places: AutostartPlaces) { lock.withLock { self.places = places } }
    public var currentPlaces: AutostartPlaces { lock.withLock { places } }
    public func drain() -> [AutostartEvent] { lock.withLock { reports.drain() } }
    public var dropped: Int { lock.withLock { reports.dropped } }

    public func seedHooks(read: (String) -> [String: Any]?) {
        lock.withLock {
            for path in places.files where places.find([path])?.found == .hooks { _ = hooks.changes(at: path, in: read(path)) }
        }
    }

    public func note(on paths: [String], by process: () -> CaptureProcess, startedBy: () -> String?, read: (String) -> [String: Any]?,
                     at now: Date = Date()) {
        lock.withLock {
            guard isWatching, let found = places.find(paths) else { return }
            let changed: [AutostartPlace] = switch found.found {
            case .shell: [.shellStartup]
            case .cron: [.cronTable]
            case .hooks: hooks.changes(at: found.path, in: read(found.path))
            }
            guard !changed.isEmpty else { return }
            let process = process()
            let weight = Self.weight(of: process, at: found.found)
            guard weight != .routine, recent.isDue(process.key + "|" + found.path, at: now) else { return }
            let starter = startedBy().map(CaptureProcess.cut)
            for place in changed {
                reports.append(AutostartEvent(process: process.reported, startedBy: starter, place: place, path: CaptureProcess.cut(found.path), at: now,
                                              bySystemDaemon: weight == .info ? true : nil))
            }
        }
    }

    enum Weight { case routine, info, warning }

    static func weight(of process: CaptureProcess, at found: AutostartPlaces.Found) -> Weight {
        let place: UInt8 = switch found { case .shell: 0; case .cron: 1; case .hooks: 2 }
        let code = RuleWire.written { $0.process(process) }.read { engf_autostart_weight($0, $1, place) }
        return switch code { case 0: .routine; case 1: .info; default: .warning }
    }
}
