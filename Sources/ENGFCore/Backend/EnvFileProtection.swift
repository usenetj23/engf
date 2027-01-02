import ENGFRust
import Foundation
import os

extension EngfFileStamp {
    init(_ info: stat) {
        self.init(device: UInt64(bitPattern: Int64(info.st_dev)), number: info.st_ino, size: info.st_size, seconds: Int64(info.st_mtimespec.tv_sec),
                  nanoseconds: Int64(info.st_mtimespec.tv_nsec), owner: UInt64(info.st_uid))
    }
}

public final class EnvFileEngine: @unchecked Sendable {
    public struct Answer: Sendable, Hashable {
        public var isAllowed: Bool
        public var watched: String?
        public var isStale = false
        public var isFollowed = false
    }

    public enum Use: Sendable, Hashable {
        case read
        case copy
        case move(to: String?)
        case replace(by: String?)

        public var newPath: String? {
            switch self { case .read, .copy: nil; case .move(let path), .replace(let path): path }
        }
    }

    public static let reportInterval: TimeInterval = 3600
    private static let free = Answer(isAllowed: true)

    private let lock = OSAllocatedUnfairLock()
    private var policy: AccessPolicy
    private var files: OpaquePointer?
    private var homes: [String] = []
    private let reported = RecentReports(interval: reportInterval), denied = RecentReports(interval: SecretEngine.reportInterval)
    private let watched = RecentReports(interval: SecretEngine.reportInterval)
    private var reports = ReportQueue<SecretReadEvent>()

    public init(config: CaptureAccessConfig) { policy = AccessPolicy(config); files = engf_env_files_new() }
    deinit { engf_env_files_free(files) }

    public func update(config: CaptureAccessConfig) {
        let policy = AccessPolicy(config)
        lock.withLockUnchecked { self.policy = policy }
    }
    public var isEnforcing: Bool { lock.withLockUnchecked { policy.config.envFileMode == .enforce } }
    public func drain() -> [SecretReadEvent] { lock.withLockUnchecked { reports.drain() } }
    public var dropped: Int { lock.withLockUnchecked { reports.dropped } }

    public func answer(_ use: Use = .read, reading path: String, _ info: stat, process key: ProcessKey, by process: () -> CaptureProcess, startedBy: () -> String? = { nil },
                       at now: Date = Date()) -> Answer {
        lock.withLockUnchecked {
            let state = Self.bytes(path) { engf_env_files_find(files, $0, $1, EngfFileStamp(info)) }
            guard policy.config.envFileMode != .off else { return Self.free }
            let taken = state != 0 ? [path] : use == .read ? [] : list(in: path)
            guard !taken.isEmpty else { return Self.free }
            let process = process()
            var answer = Answer(isAllowed: true, isStale: state == 2)
            func judge(isFollowed: Bool) -> [String] {
                let refused = taken.filter { !policy.allows(process, readingEnvFile: $0, taking: use == .read ? nil : (path, isFollowed), of: files) }
                answer.isAllowed = refused.isEmpty || policy.config.envFileMode != .enforce
                return refused
            }
            var new = state == 0 ? use.newPath : nil
            var refused = judge(isFollowed: new != nil)
            if let to = new, answer.isAllowed {
                answer.isFollowed = Self.bytes(path) { from, length in Self.bytes(to) { engf_env_files_follow(files, from, length, $0, $1) } }
                if answer.isFollowed { return answer }
                new = nil
                refused = judge(isFollowed: false)
            }
            guard !refused.isEmpty else { return answer }
            let kinds = refused.reduce(into: UInt32(0)) { kinds, file in kinds |= Self.bytes(file) { engf_env_files_kinds(files, $0, $1) } }
            let names = Self.text { engf_key_names(kinds, $0, $1) }
            let places = Set(refused.map { file in WireReader.filled { out, room in Self.bytes(file) { engf_env_files_place(files, $0, $1, out, room) } } })
            let subject = state != 0 ? stored("an .env file with keys (\(names))") : places.count == 1 ? stored("a folder with an .env file with keys (\(names))")
                : stored("a folder with \(places.count) projects that keep keys in .env files (\(names))")
            let place = places.count > 1 && new != nil ? path
                : Self.text { out, room in Self.bytes(refused[0]) { engf_env_files_place(files, $0, $1, out, room) } }
            if (answer.isAllowed ? reported : denied).isDue(process.key + "|" + place, at: now) {
                reports.append(SecretReadEvent(process: process.reported, subject: subject, path: CaptureProcess.cut(path), denied: !answer.isAllowed, at: now,
                                               place: place, startedBy: startedBy().map(CaptureProcess.cut), isTaken: use != .read))
            }
            var isReader = true
            if case .replace = use { isReader = false }
            if answer.isAllowed, isReader, policy.config.asksAfterSecretRead, watched.isDue("\(key.pid)|\(key.seconds)|\(key.microseconds)|\(place)", at: now) {
                answer.watched = subject
            }
            return answer
        }
    }

    public func hangsOnProof(_ use: Use = .read, reading path: String, _ info: stat, by process: () -> CaptureProcess) -> Bool {
        lock.withLockUnchecked {
            guard policy.config.envFileMode != .off else { return false }
            let taken = Self.bytes(path) { engf_env_files_find(files, $0, $1, EngfFileStamp(info)) } != 0 ? [path] : use == .read ? [] : list(in: path)
            guard !taken.isEmpty else { return false }
            let process = process()
            return taken.contains { file in
                process.hangsOnProof { process in
                    [false, true].map { policy.allows(process, readingEnvFile: file, taking: use == .read ? nil : (path, $0), of: files) }
                }
            }
        }
    }


    func set(homes: [EnvHome]) {
        let written = RuleWire.written { $0.list(homes) { $0.exactText($1.path); $0.number($1.device); $0.number($1.owner) } }
        lock.withLockUnchecked {
            self.homes = homes.map(\.path)
            written.read { engf_env_files_set_homes(files, $0, $1) }
        }
    }

    func wants(_ path: UnsafePointer<UInt8>, _ length: Int, isFolder: Bool) -> Bool {
        lock.withLockUnchecked { engf_env_files_wants(files, path, length, isFolder) }
    }

    func folders(around path: String) -> [String] {
        lock.withLockUnchecked { WireReader.texts(WireReader.filled { out, room in Self.bytes(path) { engf_env_files_around(files, $0, $1, out, room) } }) }
    }

    func note(_ path: String, _ info: stat, kinds: UInt32, project: String?) -> Bool {
        lock.withLockUnchecked {
            Self.bytes(path) { path, length in
                Self.bytes(project ?? "") { engf_env_files_note(files, path, length, EngfFileStamp(info), kinds, $0, $1) }
            }
        }
    }

    func forget(_ path: String) -> Bool { lock.withLockUnchecked { Self.bytes(path) { engf_env_files_forget(files, $0, $1) } } }

    public var missesFiles: Bool { lock.withLockUnchecked { engf_env_files_misses(files) } }

    public func paths(in folder: String = "") -> [String] { lock.withLockUnchecked { list(in: folder) } }

    private func list(in folder: String) -> [String] {
        WireReader.texts(WireReader.filled { out, room in Self.bytes(folder) { engf_env_files_paths(files, $0, $1, out, room) } })
    }

    public func folders(in folder: String = "") -> [String] {
        lock.withLockUnchecked { WireReader.texts(WireReader.filled { out, room in Self.bytes(folder) { engf_env_files_folders(files, $0, $1, out, room) } }) }
    }

    public var homesWithFiles: [String] { lock.withLockUnchecked { homes.filter { !list(in: $0).isEmpty } } }

    func searched(isCut: Bool?) { lock.withLockUnchecked { engf_env_files_searched(files, isCut.map { $0 ? 2 : 1 } ?? 0) } }

    func allowance(at now: Double, spent: Int) -> Int { lock.withLockUnchecked { engf_env_files_allowance(files, now, spent) } }

    func takeReady() -> String? {
        lock.withLockUnchecked {
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 2 * CaptureProcess.maximumReportedLength) { room in
                let length = engf_env_files_take_ready(files, room.baseAddress, room.count)
                return length > 0 && length <= room.count ? String(decoding: room.prefix(length), as: UTF8.self) : nil
            }
        }
    }

    func isElsewhere(_ path: String, mounts: [String]) -> Bool {
        let mounts = Self.wire(mounts)
        return lock.withLockUnchecked { Self.bytes(path) { path, length in mounts.read { engf_env_files_is_elsewhere(files, path, length, $0, $1) } } }
    }

    func walk(through folders: [String], mounts: [String], most: Int) -> OpaquePointer? {
        let folders = Self.wire(folders), mounts = Self.wire(mounts)
        return lock.withLockUnchecked { folders.read { folders, length in mounts.read { engf_env_walk_new(files, folders, length, $0, $1, most) } } }
    }

    private static func wire(_ paths: [String]) -> RuleWire { RuleWire.written { $0.list(paths) { $0.exactText($1) } } }

    private static func bytes<R>(_ text: String, _ body: (UnsafePointer<UInt8>?, Int) -> R) -> R {
        var text = text
        return text.withUTF8 { body($0.baseAddress, $0.count) }
    }

    private static func text(_ write: (UnsafeMutablePointer<UInt8>?, Int) -> Int) -> String {
        String(decoding: WireReader.filled(write), as: UTF8.self)
    }
}

extension CaptureProcess {
    public var isTool: Bool { RuleWire.written { $0.process(self) }.read(engf_access_is_tool) }
}

extension AccessPolicy {
    func allows(_ process: CaptureProcess, readingEnvFile path: String, taking taken: (path: String, isFollowed: Bool)?, of files: OpaquePointer?) -> Bool {
        RuleWire.written { $0.process(process); $0.exactText(path); $0.optional(taken) { $0.exactText($1.path); $0.flag($1.isFollowed) } }.read { engf_access_may_read_env(policy, files, $0, $1) }
    }
}
