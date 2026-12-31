import CoreServices
import Darwin
import ENGFRust
import Foundation

public final class EnvFileKeeper: @unchecked Sendable {
    public struct Tally: Sendable, Hashable {
        public var folders = 0
        public var found = 0
        public var isCut = false
        public var seconds: TimeInterval = 0
    }

    private let engine: EnvFileEngine
    private let onChange: @Sendable () -> Void
    private let onSearch: @Sendable (Tally) -> Void
    private let lock = NSLock()
    private var worker: EnvFileWorker?
    private let volumes: @Sendable () -> [EnvFileDisk.Volume]

    public init(engine: EnvFileEngine, onSearch: @escaping @Sendable (Tally) -> Void = { _ in }, onChange: @escaping @Sendable () -> Void) {
        self.engine = engine; self.onChange = onChange; self.onSearch = onSearch; volumes = EnvFileDisk.volumes
    }

    init(engine: EnvFileEngine, volumes: @escaping @Sendable () -> [EnvFileDisk.Volume]) {
        self.engine = engine; self.volumes = volumes; onChange = {}; onSearch = { _ in }
    }

    deinit { worker?.cancel() }

    public func start(homes: [String]) {
        let new = EnvFileWorker(engine: engine, volumes: volumes, onSearch: onSearch, onChange: onChange)
        replace(with: new)
        new.start(homes)
    }

    public func stop() {
        replace(with: nil)
        engine.set(homes: [])
        onChange()
    }

    private func replace(with new: EnvFileWorker?) {
        let old = lock.withLock { () -> EnvFileWorker? in defer { worker = new }; return worker }
        old?.cancel()
    }

    public func recheck(_ path: String) { lock.withLock { worker }?.add(files: [path]) }

    public func moved(_ from: String, to: String) { lock.withLock { worker }?.moved([from, to]) }

    public static func setMountsOnAccess(_ isOn: Bool) -> Bool {
        setiopolicy_np(IOPOL_TYPE_VFS_TRIGGER_RESOLVE, IOPOL_SCOPE_PROCESS, isOn ? IOPOL_VFS_TRIGGER_RESOLVE_DEFAULT : IOPOL_VFS_TRIGGER_RESOLVE_OFF) == 0
    }

    func settle() { lock.withLock { worker }?.settle() }
}

final class EnvFileWorker: @unchecked Sendable {
    private static let searchInterval = Duration.seconds(3600)
    private static let tick = 300
    private static let latency: TimeInterval = 1
    private static let moveDelay = 60
    private static let mostFolders = 64, mostFiles = 4096
    private static let mostExclusions = 8

    private struct Work {
        var isSearchDue = false
        var files: [[UInt8]: String] = [:], folders: [[UInt8]: String] = [:]
    }

    private let engine: EnvFileEngine
    private let volumes: @Sendable () -> [EnvFileDisk.Volume]
    private let onChange: @Sendable () -> Void, onSearch: @Sendable (EnvFileKeeper.Tally) -> Void
    private let queue = DispatchQueue(label: "engf.env-files", qos: .utility), events = DispatchQueue(label: "engf.env-files.events", qos: .utility)
    private let lock = NSLock()
    private var isCancelled = false, isScheduled = false, work = Work(), movedFolders: [String] = []
    private var lastSearch: ContinuousClock.Instant?
    private var streams: [FSEventStreamRef] = [], timer: DispatchSourceTimer?
    private var hasEvents = false
    private var homes: [EnvHome] = []
    private let began = ContinuousClock.now

    init(engine: EnvFileEngine, volumes: @escaping @Sendable () -> [EnvFileDisk.Volume], onSearch: @escaping @Sendable (EnvFileKeeper.Tally) -> Void,
         onChange: @escaping @Sendable () -> Void) {
        self.engine = engine; self.volumes = volumes; self.onChange = onChange; self.onSearch = onSearch
    }

    func start(_ paths: [String]) {
        queue.async { [self] in
            let homes = EnvFileDisk.local(paths, volumes: volumes())
            self.homes = homes
            guard whileRunning({ engine.set(homes: homes) }) != nil else { return }
            onChange()
            events.async { [self] in
                follow(homes.map(\.path))
                add(isSearchDue: true)
            }
        }
    }

    func cancel() {
        lock.withLock { isCancelled = true }
        events.async { [self] in
            streams.forEach(Self.end)
            streams = []
            timer?.cancel()
            timer = nil
        }
    }

    @discardableResult
    private func whileRunning<R>(_ body: () -> R) -> R? { lock.withLock { isCancelled ? nil : body() } }
    private var isRunning: Bool { lock.withLock { !isCancelled } }

    func settle() { queue.sync {}; events.sync {}; queue.sync {} }


    func add(files: [String] = [], folders: [String] = [], isSearchDue: Bool = false) {
        whileRunning {
            if isSearchDue { work.isSearchDue = true }
            for file in files {
                if work.files.count < Self.mostFiles { work.files[Array(file.utf8)] = file } else { work.isSearchDue = true }
            }
            for folder in folders { work.folders[Array(folder.utf8)] = folder }
            if work.folders.count > Self.mostFolders { work.folders = [:]; work.isSearchDue = true }
            guard !isScheduled else { return }
            isScheduled = true
            queue.async { [self] in pass() }
        }
    }

    func moved(_ folders: [String]) {
        whileRunning {
            guard movedFolders.count < Self.mostFiles else { return }
            if movedFolders.isEmpty {
                events.asyncAfter(deadline: .now() + .seconds(Self.moveDelay)) { [weak self] in
                    guard let self else { return }
                    let folders = lock.withLock { () -> [String] in defer { movedFolders = [] }; return movedFolders }
                    add(files: folders.flatMap { engine.paths(in: $0) })
                }
            }
            movedFolders += folders
        }
    }

    private func isSearch(after interval: Duration) -> Bool {
        lock.withLock { lastSearch }.map { $0.duration(to: .now) >= interval } ?? true
    }


    private func pass() {
        guard let work = whileRunning({ () -> Work in
            defer { self.work = Work(); isScheduled = false }
            return self.work
        }), !homes.isEmpty else { return }
        let mayFetchNothing: Void? = EnvFileDisk.withoutFetching {
            if work.isSearchDue, isSearch(after: .seconds(Self.tick)) {
                search(Array(work.files.values))
                return
            }
            if work.isSearchDue { whileRunning { self.work.isSearchDue = true } }
            look(at: Array(work.files.values), folders: Array(work.folders.values))
        }
        if mayFetchNothing == nil { engine.searched(isCut: true) }
    }

    private func search(_ files: [String]) {
        engine.searched(isCut: nil)
        let start = ContinuousClock.now, mounts = volumes().map(\.path)
        whileRunning { lastSearch = start }
        let (found, walked) = walk(through: homes.map(\.path), mounts, most: Int.max)
        check(files + engine.paths() + found, mounts)
        guard isRunning else { return }
        engine.searched(isCut: walked.isCut)
        var tally = walked
        tally.seconds = (ContinuousClock.now - start) / .seconds(1)
        onSearch(tally)
    }

    private func look(at files: [String], folders: [String]) {
        guard !files.isEmpty || !folders.isEmpty else { return }
        let mounts = volumes().map(\.path)
        var found: [String] = []
        if !folders.isEmpty {
            let now = began.duration(to: .now) / .seconds(1)
            let walked = walk(through: folders, mounts, most: engine.allowance(at: now, spent: 0))
            _ = engine.allowance(at: now, spent: walked.tally.folders)
            if walked.tally.isCut { whileRunning { work.isSearchDue = true } }
            found = walked.files
        }
        check(files + found, mounts)
    }

    private func walk(through folders: [String], _ mounts: [String], most: Int) -> (files: [String], tally: EnvFileKeeper.Tally) {
        guard let walk = engine.walk(through: folders, mounts: mounts, most: most) else { return ([], .init()) }
        defer { engf_env_walk_free(walk) }
        let devices = Set(homes.map(\.device))
        var tally = EnvFileKeeper.Tally()
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: Int(PATH_MAX) + 1) { room in
            while isRunning {
                let length = engf_env_walk_next(walk, room.baseAddress, room.count - 1)
                guard length > 0 else { break }
                guard length < room.count else { continue }
                room[length] = 0
                tally.folders += 1
                room.withMemoryRebound(to: CChar.self) { path in
                    EnvFileDisk.list(path.baseAddress!, on: devices) { engf_env_walk_entry(walk, $0, $1, $2) }
                }
            }
        }
        let found = WireReader.texts(WireReader.filled { engf_env_walk_found(walk, $0, $1) })
        tally.found = found.count
        tally.isCut = engf_env_walk_is_cut(walk)
        return (found, tally)
    }

    private func check(_ files: [String], _ mounts: [String]) {
        var seen = Set<[UInt8]>(), changed = false
        for path in files where isRunning && seen.insert(Array(path.utf8)).inserted {
            if check(path, mounts) { changed = true }
        }
        for _ in 0..<Self.mostFiles {
            guard isRunning, let path = engine.takeReady() else { break }
            if check(path, mounts) { changed = true }
        }
        if changed, isRunning { onChange() }
    }

    private func check(_ path: String, _ mounts: [String], isRenamed: Bool = false) -> Bool {
        guard !engine.isElsewhere(path, mounts: mounts) else { return false }
        switch EnvFileDisk.look(at: path) {
        case .unreadable: return false
        case .gone: return whileRunning { engine.forget(path) } ?? false
        case .named(let name):
            let wasKnown = whileRunning { engine.forget(path) } ?? false
            return !isRenamed && check(name, mounts, isRenamed: true) || wasKnown
        case .read(let info, let kinds):
            let project = kinds == 0 ? nil : engine.folders(around: path).first(where: EnvFileDisk.holdsRepository)
            return whileRunning { engine.note(path, info, kinds: kinds, project: project) } ?? false
        }
    }


    private final class Weak { weak var worker: EnvFileWorker?; init(_ worker: EnvFileWorker) { self.worker = worker } }

    private func follow(_ homes: [String]) {
        guard isRunning, !homes.isEmpty else { return }
        let groups = stride(from: 0, to: homes.count, by: Self.mostExclusions).map { Array(homes[$0..<min($0 + Self.mostExclusions, homes.count)]) }
        streams = groups.compactMap(stream)
        hasEvents = streams.count == groups.count
        let timer = DispatchSource.makeTimerSource(queue: events)
        timer.schedule(deadline: .now() + .seconds(Self.tick), repeating: .seconds(Self.tick), leeway: .seconds(30))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            if !hasEvents || lock.withLock({ work.isSearchDue }) || isSearch(after: Self.searchInterval) { add(isSearchDue: true) }
        }
        timer.resume()
        self.timer = timer
    }

    private func stream(_ homes: [String]) -> FSEventStreamRef? {
        var context = FSEventStreamContext(version: 0, info: Unmanaged.passRetained(Weak(self)).toOpaque(), retain: nil,
                                           release: { info in info.map { Unmanaged<Weak>.fromOpaque($0).release() } }, copyDescription: nil)
        let created = FSEventStreamCreate(nil, { _, info, count, paths, flags, _ in
            guard let info, let worker = Unmanaged<Weak>.fromOpaque(info).takeUnretainedValue().worker else { return }
            worker.received(count, paths.assumingMemoryBound(to: UnsafePointer<CChar>.self), flags)
        }, &context, homes as CFArray, FSEventStreamEventId(kFSEventStreamEventIdSinceNow), Self.latency,
        FSEventStreamCreateFlags(kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagNoDefer))
        guard let created else { return nil }
        FSEventStreamSetExclusionPaths(created, homes.map { $0 + "/Library" } as CFArray)
        FSEventStreamSetDispatchQueue(created, events)
        guard FSEventStreamStart(created) else {
            FSEventStreamInvalidate(created)
            FSEventStreamRelease(created)
            return nil
        }
        return created
    }

    private static func end(_ stream: FSEventStreamRef) {
        FSEventStreamStop(stream)
        FSEventStreamInvalidate(stream)
        FSEventStreamRelease(stream)
    }

    private func received(_ count: Int, _ paths: UnsafePointer<UnsafePointer<CChar>>, _ flags: UnsafePointer<FSEventStreamEventFlags>) {
        let lost = FSEventStreamEventFlags(kFSEventStreamEventFlagMustScanSubDirs), isFolder = FSEventStreamEventFlags(kFSEventStreamEventFlagItemIsDir)
        let moved = FSEventStreamEventFlags(kFSEventStreamEventFlagItemRenamed | kFSEventStreamEventFlagItemRemoved | kFSEventStreamEventFlagItemCloned)
        var files: [String] = [], folders: [String] = [], isSearchDue = false
        for index in 0..<count {
            let path = paths[index], flag = flags[index], length = strlen(path)
            if flag & lost != 0 { isSearchDue = true; continue }
            let folder = flag & isFolder != 0
            guard !folder || flag & moved != 0, let text = String(validatingCString: path) else { continue }
            if folder { files += engine.paths(in: text) }
            guard path.withMemoryRebound(to: UInt8.self, capacity: length, { engine.wants($0, length, isFolder: folder) }) else { continue }
            if folder { folders.append(text) } else { files.append(text) }
        }
        if isSearchDue || !files.isEmpty || !folders.isEmpty { add(files: files, folders: folders, isSearchDue: isSearchDue) }
    }
}
