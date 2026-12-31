import ENGFRust
import Foundation

public enum FileAction: String, Sendable, Codable, Hashable, CaseIterable {
    case write, create, rename, delete, link, attributes, mount
}

public struct ProtectedPlaces: Sendable, Equatable {
    public enum Place: Sendable, Hashable { case data, app }

    private final class Handle: @unchecked Sendable {
        let pointer: OpaquePointer?
        init(_ wire: RuleWire) { pointer = wire.read(engf_guarded_new) }
        deinit { engf_guarded_free(pointer) }
        func list(_ which: UInt8) -> [String] { WireReader.texts(WireReader.filled { engf_guarded_list(pointer, which, $0, $1) }) }
    }

    private let handle: Handle
    public let dataFolders: [String]
    public let apps: [String]
    public let movableParents: [String]

    public init(homes: [String], extensionIDs: [String] = [], app: String = "/Applications/eNGF.app") {
        let listed = Handle(RuleWire.written { $0.list(homes) { $0.exactText($1) }; $0.list(extensionIDs) { $0.exactText($1) }; $0.exactText(app) })
        handle = Handle(RuleWire.written { $0.list(homes) { $0.text($1) }; $0.list(extensionIDs) { $0.text($1) }; $0.text(app) })
        dataFolders = listed.list(0)
        apps = listed.list(1)
        movableParents = listed.list(2)
    }

    public static func == (a: ProtectedPlaces, b: ProtectedPlaces) -> Bool {
        a.dataFolders == b.dataFolders && a.apps == b.apps && a.movableParents == b.movableParents
    }

    func touched(_ action: FileAction, _ paths: [String], isExact: Bool) -> (place: Place, path: String)? {
        let change: UInt8 = switch action { case .rename: 1; case .mount: 2; default: 0 }
        let found = RuleWire.written { $0.list(paths) { $0.text($1) } }.read { engf_guarded_touched(handle.pointer, change, isExact, $0, $1) }
        guard found != UInt32.max else { return nil }
        let index = Int(found & 0x7FFF_FFFF)
        return (found >> 31 == 1 ? .app : .data, paths.indices.contains(index) ? paths[index] : "")
    }
}

public struct FileProtectionEvent: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var process: CaptureProcess
    public var action: FileAction
    public var path: String
    public var denied: Bool
    public var at: Date

    public init(id: UUID = UUID(), process: CaptureProcess, action: FileAction, path: String, denied: Bool, at: Date) {
        self.id = id; self.process = process; self.action = action; self.path = path; self.denied = denied; self.at = at
    }
}

public final class FileProtectionEngine: @unchecked Sendable {
    public static let reportInterval: TimeInterval = 60

    private let lock = NSLock()
    private var policy: AccessPolicy
    private var places: ProtectedPlaces
    private let recent = RecentReports(interval: reportInterval)
    private var reports = ReportQueue<FileProtectionEvent>()

    public init(config: CaptureAccessConfig, places: ProtectedPlaces) { policy = AccessPolicy(config); self.places = places }

    public func update(config: CaptureAccessConfig) {
        let policy = AccessPolicy(config)
        lock.withLock { self.policy = policy }
    }
    public func update(places: ProtectedPlaces) { lock.withLock { self.places = places } }
    public var currentPlaces: ProtectedPlaces { lock.withLock { places } }
    public func drain() -> [FileProtectionEvent] { lock.withLock { reports.drain() } }
    public var dropped: Int { lock.withLock { reports.dropped } }

    public func hangsOnProof(_ action: FileAction, on paths: [String], isExact: Bool, by process: () -> CaptureProcess) -> Bool {
        lock.withLock {
            guard policy.config.protectionMode != .off, let touched = places.touched(action, paths, isExact: isExact) else { return false }
            return process().hangsOnProof { policy.allows($0, changing: touched.place) }
        }
    }

    public func allows(_ action: FileAction, on paths: [String], isExact: Bool, by process: () -> CaptureProcess, at now: Date = Date()) -> Bool {
        lock.withLock {
            guard policy.config.protectionMode != .off, let touched = places.touched(action, paths, isExact: isExact) else { return true }
            let process = process()
            if policy.allows(process, changing: touched.place) { return true }
            let denies = policy.config.protectionMode == .enforce
            report(FileProtectionEvent(process: process.reported, action: action, path: CaptureProcess.cut(touched.path), denied: denies, at: now))
            return !denies
        }
    }

    private func report(_ event: FileProtectionEvent) {
        if recent.isDue(event.process.key + "|" + event.action.rawValue, at: event.at) { reports.append(event) }
    }
}

struct ReportQueue<Report> {
    private var waiting: [Report] = []
    private(set) var dropped = 0

    mutating func append(_ report: Report) {
        if waiting.count >= FilterLimits.captureAccessQueue {
            let excess = waiting.count - FilterLimits.captureAccessQueue * 3 / 4
            waiting.removeFirst(excess)
            dropped += excess
        }
        waiting.append(report)
    }

    mutating func amend(where matches: (Report) -> Bool, _ change: (inout Report) -> Void) -> Bool {
        guard let index = waiting.lastIndex(where: matches) else { return false }
        change(&waiting[index])
        return true
    }

    mutating func drain() -> [Report] {
        defer { waiting.removeAll(keepingCapacity: true) }
        return waiting
    }
}
