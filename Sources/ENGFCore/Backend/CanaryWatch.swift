import ENGFRust
import Foundation

public struct CanaryPlaces: Sendable, Equatable {
    private final class Handle: @unchecked Sendable {
        let pointer: OpaquePointer?
        init(_ wire: RuleWire) { pointer = wire.read(engf_canaries_new) }
        deinit { engf_canaries_free(pointer) }
        var paths: [String] { WireReader.texts(WireReader.filled { engf_canaries_list(pointer, $0, $1) }) }
    }

    private let handle: Handle
    public let paths: [String]

    public init(homes: [String], canaries: [String]) {
        let listed = Handle(RuleWire.written { $0.list(homes) { $0.exactText($1) }; $0.list(canaries) { $0.exactText($1) } })
        handle = Handle(RuleWire.written { $0.list(homes) { $0.text($1) }; $0.list(canaries) { $0.text($1) } })
        paths = listed.paths
    }

    public static func == (a: CanaryPlaces, b: CanaryPlaces) -> Bool { a.paths == b.paths }

    func canary(in paths: [String]) -> String? {
        let found = RuleWire.written { $0.list(paths) { $0.text($1) } }.read { engf_canaries_find(handle.pointer, $0, $1) }
        guard found != UInt32.max, paths.indices.contains(Int(found)) else { return nil }
        return paths[Int(found)]
    }
}

public struct CanaryEvent: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var process: CaptureProcess
    public var action: FileAction
    public var path: String
    public var at: Date

    public init(id: UUID = UUID(), process: CaptureProcess, action: FileAction, path: String, at: Date) {
        self.id = id; self.process = process; self.action = action; self.path = path; self.at = at
    }

    var isPlausible: Bool { EndpointIPC.isPlausible(process) && !path.isEmpty && path.utf8.count <= EndpointIPC.maximumPathLength }
}

public final class CanaryEngine: @unchecked Sendable {
    public static let reportInterval: TimeInterval = 60

    private let lock = NSLock()
    private var policy: AccessPolicy
    private var places: CanaryPlaces
    private let recent = RecentReports(interval: reportInterval)
    private var reports = ReportQueue<CanaryEvent>()

    public init(config: CaptureAccessConfig, places: CanaryPlaces) { policy = AccessPolicy(config); self.places = places }

    public func update(config: CaptureAccessConfig) {
        let policy = AccessPolicy(config)
        lock.withLock { self.policy = policy }
    }
    public func update(places: CanaryPlaces) { lock.withLock { self.places = places } }
    public var currentPlaces: CanaryPlaces { lock.withLock { places } }
    public var config: CaptureAccessConfig { lock.withLock { policy.config } }
    public func drain() -> [CanaryEvent] { lock.withLock { reports.drain() } }
    public var dropped: Int { lock.withLock { reports.dropped } }

    public func hangsOnProof(_ process: CaptureProcess) -> Bool { lock.withLock { policy.config.watchesCanaries && process.hangsOnProof(policy.isOwn) } }

    public func note(_ action: FileAction, on paths: [String], by process: () -> CaptureProcess, at now: Date = Date()) {
        lock.withLock {
            guard policy.config.watchesCanaries, let path = places.canary(in: paths) else { return }
            let process = process()
            guard !policy.isOwn(process), recent.isDue(process.key + "|" + action.rawValue + "|" + path, at: now) else { return }
            reports.append(CanaryEvent(process: process.reported, action: action, path: CaptureProcess.cut(path), at: now))
        }
    }
}
