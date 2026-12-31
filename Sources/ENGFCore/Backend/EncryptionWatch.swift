import Darwin
import ENGFRust
import Foundation

public struct EncryptionPlaces: Sendable, Equatable {
    static let folders = ["Desktop", "Documents", "Downloads", "Movies", "Music", "Pictures", "Library/Mobile Documents", "Library/CloudStorage"]

    public let prefixes: [String]

    public init(homes: [String]) {
        prefixes = homes.filter { $0.hasPrefix("/") && $0.count > 1 }.flatMap { home in Self.folders.map { "\(home)/\($0)/" } }
    }

    public func holds(_ path: String) -> Bool { prefixes.contains { path.hasPrefix($0) } }
}

public struct WatchedFile: Sendable, Hashable {
    static let youngest: TimeInterval = 60

    public var path: String
    public var device: UInt64
    public var number: UInt64
    public var isRegular: Bool
    public var made: Date
    public var written: Date

    public init(path: String, device: UInt64, number: UInt64, isRegular: Bool, made: Date, written: Date) {
        self.path = path; self.device = device; self.number = number; self.isRegular = isRegular; self.made = made; self.written = written
    }

    public init(path: String, _ info: stat) {
        self.init(path: path, device: UInt64(bitPattern: Int64(info.st_dev)), number: info.st_ino, isRegular: info.st_mode & S_IFMT == S_IFREG,
                  made: Date(timeIntervalSince1970: TimeInterval(info.st_birthtimespec.tv_sec)),
                  written: Date(timeIntervalSince1970: TimeInterval(info.st_mtimespec.tv_sec)))
    }

    public func isJustWritten(at now: Date = Date()) -> Bool { now.timeIntervalSince(written) <= Self.youngest }

    func isOld(at now: Date) -> Bool { now.timeIntervalSince(made) > Self.youngest }
}

enum FileSample {
    static let length = 4096

    static func looksEncrypted(_ file: WatchedFile) -> Bool {
        let descriptor = open(file.path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_flags & UInt32(SF_DATALESS) == 0 else { return false }
        let found = WatchedFile(path: file.path, info)
        guard found.isRegular, found.device == file.device, found.number == file.number else { return false }
        return withUnsafeTemporaryAllocation(of: UInt8.self, capacity: length) { buffer in
            let count = pread(descriptor, buffer.baseAddress, length, 0)
            return count > 0 && engf_encryption_looks(buffer.baseAddress, count)
        }
    }
}

public struct EncryptionEvent: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var process: CaptureProcess
    public var pidVersion: Int32
    public var user: uid_t
    public var files: Int
    public var path: String
    public var isPaused: Bool
    public var at: Date

    public init(id: UUID = UUID(), process: CaptureProcess, pidVersion: Int32, user: uid_t, files: Int, path: String, isPaused: Bool, at: Date) {
        self.id = id; self.process = process; self.pidVersion = pidVersion; self.user = user; self.files = files; self.path = path
        self.isPaused = isPaused; self.at = at
    }

    public var execution: ProcessExecution? { process.pid.map { ProcessExecution(pid: $0, version: pidVersion) } }

    public var isPlausible: Bool {
        EndpointIPC.isPlausible(process) && files > 0 && !path.isEmpty && path.utf8.count <= EndpointIPC.maximumPathLength
    }
}

public struct PausedPrograms: Sendable {
    public private(set) var events: [EncryptionEvent] = []
    private var seenStopped: Set<ProcessExecution> = []

    public init(_ events: [EncryptionEvent] = []) { self.events = events }

    public mutating func add(_ new: [EncryptionEvent]) {
        let known = Set(new.map(\.execution))
        events = events.filter { !known.contains($0.execution) } + new
    }

    public mutating func remove(where isGone: (EncryptionEvent) -> Bool) {
        events.removeAll(where: isGone)
        seenStopped.formIntersection(events.compactMap(\.execution))
    }

    public mutating func refresh(_ state: (ProcessExecution) -> ProcessExecution.State) {
        var seen = seenStopped
        remove { event in
            guard let execution = event.execution else { return true }
            switch state(execution) {
            case .ended: return true
            case .stopped: seen.insert(execution); return false
            case .running: return seen.contains(execution)
            }
        }
        seenStopped = seen.intersection(events.compactMap(\.execution))
    }
}

public final class EncryptionEngine: @unchecked Sendable {
    public enum Change: Sendable { case written, removed }
    public struct Actor: Sendable {
        public var execution: ProcessExecution
        public var realUser: uid_t
        public var effectiveUser: uid_t
        public var process: CaptureProcess

        public init(execution: ProcessExecution, realUser: uid_t, effectiveUser: uid_t, process: CaptureProcess) {
            self.execution = execution; self.realUser = realUser; self.effectiveUser = effectiveUser; self.process = process
        }
    }

    public struct Processes: Sendable {
        public var signal: @Sendable (ProcessExecution, Int32) -> Int32
        public var state: @Sendable (ProcessExecution) -> ProcessExecution.State

        public init(signal: @escaping @Sendable (ProcessExecution, Int32) -> Int32 = { $0.signal($1) },
                    state: @escaping @Sendable (ProcessExecution) -> ProcessExecution.State = { $0.state }) {
            self.signal = signal; self.state = state
        }
    }

    public static let reportInterval: TimeInterval = 30
    private static let mostWaiting = 512
    public static let mostPaused = 64
    private static let mostRemembered = 256

    private let lock = NSLock()
    private let reading = DispatchQueue(label: "encryption.read", qos: .utility)
    private let judging = DispatchQueue(label: "encryption.judge", qos: .userInitiated)
    private let processes: Processes
    private let save: @Sendable ([EncryptionEvent]) -> Bool
    private let later: Later
    private var policy: AccessPolicy
    private var places: EncryptionPlaces
    private var user: uid_t?
    private var waiting = 0
    private var reports = ReportQueue<EncryptionEvent>()
    private let tracker = engf_encryption_new()
    private let recent = RecentReports(interval: reportInterval)
    private var paused = PausedPrograms()
    private var pausedBefore: [ProcessExecution] = []

    public typealias Later = @Sendable (DispatchQueue, @escaping @Sendable () -> Void) -> Void

    public init(config: CaptureAccessConfig, places: EncryptionPlaces, processes: Processes = Processes(),
                save: @escaping @Sendable ([EncryptionEvent]) -> Bool = { _ in true },
                later: @escaping Later = { queue, look in queue.asyncAfter(deadline: .now() + 1, execute: look) }) {
        policy = AccessPolicy(config); self.places = places; self.processes = processes; self.save = save; self.later = later
    }

    deinit { engf_encryption_free(tracker) }

    public func update(config: CaptureAccessConfig) {
        let policy = AccessPolicy(config)
        lock.withLock { self.policy = policy }
        judging.async { [self] in
            changePaused { paused in
                paused.remove { event in
                    guard policy.config.encryptionMode != .enforce || policy.allowsEncryption(by: event.process), let execution = event.execution else { return false }
                    return [0, ESRCH].contains(processes.signal(execution, SIGCONT))
                }
            }
        }
    }
    public func update(places: EncryptionPlaces) { lock.withLock { self.places = places } }
    public var currentPlaces: EncryptionPlaces { lock.withLock { places } }

    public func restore(_ events: [EncryptionEvent]) {
        judging.async { [self] in
            paused = PausedPrograms(events.suffix(Self.mostPaused))
            pausedBefore = paused.events.compactMap(\.execution)
        }
    }

    public func pausedPrograms(of user: uid_t) -> [EncryptionEvent] {
        judging.sync {
            changePaused { $0.refresh(processes.state) }
            return paused.events.filter { $0.user == user }
        }
    }

    public func drain() -> [EncryptionEvent] { lock.withLock { reports.drain().filter { !$0.isPaused || $0.user == user } } }
    public var dropped: Int { lock.withLock { reports.dropped } }

    public func setUser(_ user: uid_t?) { lock.withLock { self.user = user.flatMap { $0 >= 500 ? $0 : nil } } }

    public func hangsOnProof(_ process: CaptureProcess) -> Bool {
        lock.withLock { policy.config.encryptionMode != .off && process.hangsOnProof(policy.allowsEncryption) }
    }

    public func note(_ change: Change, of file: WatchedFile, by actor: () -> Actor, at now: Date = Date()) {
        guard file.isRegular, change == .written || file.isOld(at: now) else { return }
        let policy: AccessPolicy? = lock.withLock {
            guard self.policy.config.encryptionMode != .off, places.holds(file.path) else { return nil }
            guard waiting < Self.mostWaiting else { return nil }
            waiting += 1
            return self.policy
        }
        guard let policy else { return }
        let actor = actor()
        guard !policy.allowsEncryption(by: actor.process) else { return lock.withLock { waiting -= 1 } }
        reading.async { [self] in
            let counts = change == .removed || FileSample.looksEncrypted(file)
            lock.withLock { waiting -= 1 }
            if counts { judging.async { [self] in judge(change, of: file, by: actor, at: now) } }
        }
    }

    private func judge(_ change: Change, of file: WatchedFile, by actor: Actor, at now: Date) {
        let (policy, user) = lock.withLock { (self.policy, self.user) }
        guard policy.config.encryptionMode != .off, !policy.allowsEncryption(by: actor.process) else { return }
        var key = "\(actor.execution.pid)|\(actor.execution.version)"
        let code: UInt8 = change == .removed ? 2 : file.isOld(at: now) ? 0 : 1
        let files = key.withUTF8 { engf_encryption_note(tracker, $0.baseAddress, $0.count, code, file.device, file.number, now.timeIntervalSinceReferenceDate) }
        guard files > 0, recent.isDue(key, at: now) else { return }
        let isTheirs = user != nil && actor.realUser == user && actor.effectiveUser == user && actor.execution.pid > 1
        var event = EncryptionEvent(process: actor.process.reported, pidVersion: actor.execution.version, user: actor.realUser, files: files,
                                    path: CaptureProcess.cut(file.path), isPaused: false, at: now)
        if policy.config.encryptionMode == .enforce, isTheirs, paused.events.count < Self.mostPaused, !pausedBefore.contains(actor.execution) {
            event.isPaused = pause(actor.execution, event)
        }
        lock.withLock { reports.append(event) }
    }

    private func pause(_ execution: ProcessExecution, _ event: EncryptionEvent) -> Bool {
        var stopped = event
        stopped.isPaused = true
        paused.add([stopped])
        guard save(paused.events), processes.signal(execution, SIGSTOP) == 0 else {
            changePaused { $0.remove { $0.id == event.id } }
            return false
        }
        later(judging) { [self] in changePaused { $0.refresh(processes.state) } }
        pausedBefore = (pausedBefore + [execution]).suffix(Self.mostRemembered)
        return true
    }

    private func changePaused(_ change: (inout PausedPrograms) -> Void) {
        let count = paused.events.count
        change(&paused)
        if paused.events.count != count { _ = save(paused.events) }
    }

    func finish() {
        reading.sync {}
        judging.sync {}
    }
}
