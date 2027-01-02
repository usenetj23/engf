import Darwin
import ENGFRust
import Foundation

public struct ProcessKey: Sendable, Codable, Hashable {
    public var pid: Int32
    public var seconds: Int64
    public var microseconds: Int32

    public init(pid: Int32, seconds: Int64, microseconds: Int32) { self.pid = pid; self.seconds = seconds; self.microseconds = microseconds }

    public static func read(pid: Int32) -> (key: ProcessKey, parent: Int32)? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard pid > 0, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return (ProcessKey(pid: pid, seconds: Int64(clamping: info.pbi_start_tvsec), microseconds: Int32(clamping: info.pbi_start_tvusec)),
                Int32(clamping: info.pbi_ppid))
    }

    static func isCopy(pid: Int32) -> Bool? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard pid > 0, proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size else { return nil }
        return info.pbi_flags & UInt32(PROC_FLAG_EXEC) == 0
    }
}

public struct StartedProgram: Sendable, Codable, Hashable {
    public var path: String
    public var signingID: String?
    public var teamID: String?
    public var isPlatformBinary: Bool
    public var codeHash: String?

    public init(path: String, signingID: String? = nil, teamID: String? = nil, isPlatformBinary: Bool = false, codeHash: String? = nil) {
        self.path = path; self.signingID = signingID; self.teamID = teamID; self.isPlatformBinary = isPlatformBinary; self.codeHash = codeHash
    }

    public init(_ running: RunningProcess) {
        self.init(path: running.program.path, signingID: running.program.signingID, teamID: running.program.teamID,
                  isPlatformBinary: running.program.isPlatformBinary, codeHash: CodeSignature.kernelHash(pid: running.pid))
    }

    var unchecked: ResponsibleApp {
        var signing = CodeSigning(kind: isPlatformBinary ? .appleSystem : codeHash != nil ? .adHoc : .unsigned)
        signing.identifier = isPlatformBinary ? signingID : nil
        signing.cdhash = codeHash
        if !isPlatformBinary, teamID != nil { signing.claimed = ClaimedSigner(identifier: signingID, teamID: teamID, status: 0) }
        let identity = BundlePlace.identity(path: path, signing: signing)
        return ResponsibleApp(identity)
    }

    var isPlausible: Bool {
        !path.isEmpty && [path, signingID, teamID, codeHash].allSatisfy { ($0?.utf8.count ?? 0) <= EndpointIPC.maximumPathLength }
    }
}

public enum SuspicionReason: String, Sendable, Codable, Hashable {
    case signatureInvalid
    case readSecret
    case newServer

    public var text: String {
        switch self {
        case .signatureInvalid: stored("The program's code changed while it ran")
        case .readSecret: stored("The program, or one that started it, read passwords or keys of another program")
        case .newServer: stored("The program has a flaw used in attacks, and this server is new to it")
        }
    }
}

public struct SuspectProcess: Sendable, Codable, Hashable, Identifiable {
    public static let secretWindow: TimeInterval = 600

    public var id: UUID
    public var process: ProcessKey
    public var reason: SuspicionReason
    public var at: Date
    public var program: String
    public var subject: String?
    public var reader: ProcessKey?

    public init(id: UUID = UUID(), process: ProcessKey, reason: SuspicionReason, at: Date, program: String, subject: String? = nil, reader: ProcessKey? = nil) {
        self.id = id; self.process = process; self.reason = reason; self.at = at; self.program = program; self.subject = subject; self.reader = reader
    }

    var matter: String {
        [program, subject ?? "", reader.map { "\($0.pid)|\($0.seconds)|\($0.microseconds)" } ?? ""].joined(separator: "\u{0}")
    }
}

public struct ProcessNews: Sendable, Codable, Hashable {
    public struct Origin: Sendable, Codable, Hashable {
        public var process: ProcessKey
        public var programs: [StartedProgram]
        public init(process: ProcessKey, programs: [StartedProgram]) { self.process = process; self.programs = programs }
    }

    public struct StartFolder: Sendable, Codable, Hashable {
        public var pid: Int32, version: Int32
        public var path: String
        public var seconds: Int64?, microseconds: Int32?
        public init(pid: Int32, version: Int32, path: String, seconds: Int64? = nil, microseconds: Int32? = nil) {
            self.pid = pid; self.version = version; self.path = path; self.seconds = seconds; self.microseconds = microseconds
        }
    }

    public struct Fork: Sendable, Codable, Hashable {
        public var pid: Int32, version: Int32, parent: Int32, parentVersion: Int32
        public init(pid: Int32, version: Int32, parent: Int32, parentVersion: Int32) {
            self.pid = pid; self.version = version; self.parent = parent; self.parentVersion = parentVersion
        }
    }

    public static let maximumItems = 20_000

    public var origins: [Origin]
    public var ended: [ProcessKey]
    public var suspects: [SuspectProcess]
    public var follows: Bool?
    public var folders: [StartFolder]?
    public var forks: [Fork]?

    public init(origins: [Origin] = [], ended: [ProcessKey] = [], suspects: [SuspectProcess] = [], follows: Bool? = nil, folders: [StartFolder]? = nil,
                forks: [Fork]? = nil) {
        self.origins = origins; self.ended = ended; self.suspects = suspects; self.follows = follows; self.folders = folders; self.forks = forks
    }

    public var isEmpty: Bool {
        origins.isEmpty && ended.isEmpty && suspects.isEmpty && follows == nil && folders?.isEmpty != false && forks?.isEmpty != false
    }

    var isPlausible: Bool {
        origins.count <= Self.maximumItems && ended.count <= Self.maximumItems && suspects.count <= Self.maximumItems
            && origins.allSatisfy { $0.programs.count <= ProcessTree.maximumDepth && $0.programs.allSatisfy(\.isPlausible) }
            && suspects.allSatisfy { $0.program.utf8.count <= EndpointIPC.maximumPathLength && ($0.subject?.utf8.count ?? 0) <= EndpointIPC.maximumPathLength }
            && (folders ?? []).count <= Self.maximumItems && (forks ?? []).count <= Self.maximumItems
            && (folders ?? []).allSatisfy { $0.path.hasPrefix("/") && $0.path.utf8.count <= EndpointIPC.maximumPathLength }
    }

    func parts(of size: Int = 200) -> [ProcessNews] {
        var parts = stride(from: 0, to: origins.count, by: size).map { ProcessNews(origins: Array(origins[$0..<min($0 + size, origins.count)])) }
        parts += stride(from: 0, to: ended.count, by: size * 10).map { ProcessNews(ended: Array(ended[$0..<min($0 + size * 10, ended.count)])) }
        parts += stride(from: 0, to: suspects.count, by: size).map { ProcessNews(suspects: Array(suspects[$0..<min($0 + size, suspects.count)])) }
        let folders = folders ?? []
        parts += stride(from: 0, to: folders.count, by: size).map { ProcessNews(folders: Array(folders[$0..<min($0 + size, folders.count)])) }
        let forks = forks ?? []
        parts += stride(from: 0, to: forks.count, by: size * 10).map { ProcessNews(forks: Array(forks[$0..<min($0 + size * 10, forks.count)])) }
        if follows != nil { parts.insert(ProcessNews(follows: follows), at: 0) }
        return parts
    }
}

public final class ProcessTree: @unchecked Sendable {
    public static let maximumDepth = 16
    static let capacity = 16_384

    private let lock = NSLock()
    private let tree = engf_lineage_new(capacity, maximumDepth)

    public init() {}
    deinit { engf_lineage_free(tree) }

    public func forked(_ child: ProcessKey, from parent: ProcessKey, running program: StartedProgram) {
        let wire = RuleWire.written { $0.program(program) }
        lock.withLock { wire.read { engf_lineage_forked(tree, child.wire, parent.wire, $0, $1) } }
    }

    public func executed(_ process: ProcessKey, _ program: StartedProgram) -> ProcessNews {
        let wire = RuleWire.written { $0.program(program) }
        return news { wire.read { engf_lineage_executed(tree, process.wire, $0, $1) } }
    }

    public func exited(_ process: ProcessKey) -> ProcessNews { news { engf_lineage_exited(tree, process.wire) } }

    public struct Running: Sendable, Hashable {
        public var process: ProcessKey
        public var parent: ProcessKey?
        public var program: StartedProgram
        public init(process: ProcessKey, parent: ProcessKey?, program: StartedProgram) { self.process = process; self.parent = parent; self.program = program }
    }

    public func learned(_ running: [Running]) {
        let wire = RuleWire.written {
            $0.list(running) { wire, found in
                wire.key(found.process)
                wire.optional(found.parent) { $0.key($1) }
                wire.raw(RuleWire.written { $0.program(found.program) }.bytes)
            }
        }
        _ = lock.withLock { wire.read { engf_lineage_learned(tree, $0, $1) } }
    }

    public func snapshot() -> [ProcessNews.Origin] { news { engf_lineage_snapshot(tree) }.origins }

    public func removeAll() { lock.withLock { engf_lineage_clear(tree) } }
    public var count: Int { lock.withLock { engf_lineage_count(tree) } }

    private func news(_ change: () -> Int) -> ProcessNews {
        let bytes: [UInt8] = lock.withLock {
            let length = change()
            guard length > 0 else { return [] }
            return [UInt8](unsafeUninitializedCapacity: length) { $1 = min(engf_lineage_take(tree, $0.baseAddress, length), length) }
        }
        var reader = WireReader(bytes)
        guard !bytes.isEmpty, let origins = reader.list({ $0.origin() }), let ended = reader.list({ $0.key() }) else { return ProcessNews() }
        return ProcessNews(origins: origins, ended: ended)
    }
}

public final class ProcessBook: @unchecked Sendable {
    private static let capacity = 8_192
    private static let maximumSuspects = 256

    private let lock = NSLock()
    private let book = engf_book_new(capacity, maximumSuspects, SuspectProcess.secretWindow)
    private var apps: [StartedProgram: ResponsibleApp] = [:]

    public init() {}
    deinit { engf_book_free(book) }

    public func apply(_ news: ProcessNews) {
        let wire = RuleWire.written { $0.news(news) }
        _ = lock.withLock { wire.read { engf_book_apply(book, $0, $1) } }
    }

    public func linkEnded() { lock.withLock { engf_book_link_ended(book) } }

    public var isFollowing: Bool { lock.withLock { engf_book_follows(book) } }
    public var hasSuspects: Bool { lock.withLock { engf_book_has_suspects(book) } }

    func programs(before process: ProcessKey, check: (StartedProgram) -> ResponsibleApp) -> [ResponsibleApp] {
        var known = WireReader(lock.withLock { WireReader.filled { engf_book_programs(book, process.wire, $0, $1) } })
        return (known.list { $0.program() } ?? []).map { program in
            if let app = lock.withLock({ apps[program] }) { return app }
            let app = check(program)
            lock.withLock {
                if apps.count >= Self.capacity { apps.removeAll() }
                apps[program] = app
            }
            return app
        }
    }

    public func suspicion(of line: [ProcessKey], host: String, at now: Date) -> SuspectProcess? {
        let line = line.map(\.wire)
        var host = host
        let told = host.withUTF8 { host in
            lock.withLock {
                WireReader.filled { engf_book_suspicion(book, line, line.count, host.baseAddress, host.count, now.timeIntervalSinceReferenceDate, $0, $1) }
            }
        }
        return told.isEmpty ? nil : try? JSONDecoder().decode(SuspectProcess.self, from: Data(told))
    }

    public func acknowledge(_ id: UUID, host: String) {
        var host = host
        host.withUTF8 { host in
            withUnsafeBytes(of: id.uuid) { id in
                lock.withLock { engf_book_acknowledge(book, id.bindMemory(to: UInt8.self).baseAddress, host.baseAddress, host.count) }
            }
        }
    }
}

private extension ProcessKey {
    var wire: EngfProcessKey { EngfProcessKey(seconds: seconds, pid: pid, microseconds: microseconds) }
}

private extension RuleWire {
    mutating func key(_ key: ProcessKey) { number(key.seconds); number(key.pid); number(key.microseconds) }

    mutating func program(_ program: StartedProgram) {
        exactText(program.path); optionalExactText(program.signingID); optionalExactText(program.teamID)
        flag(program.isPlatformBinary); optionalExactText(program.codeHash)
    }

    mutating func news(_ news: ProcessNews) {
        optional(news.follows) { $0.flag($1) }
        list(news.origins) { wire, origin in
            wire.key(origin.process)
            wire.list(origin.programs) { wire, program in wire.raw(RuleWire.written { $0.program(program) }.bytes) }
        }
        list(news.ended) { $0.key($1) }
        list(news.suspects) { wire, suspect in
            withUnsafeBytes(of: suspect.id.uuid) { $0.forEach { wire.byte($0) } }
            wire.key(suspect.process); wire.flag(suspect.reason == .readSecret); wire.time(suspect.at)
            wire.exactText(suspect.matter)
            wire.raw((try? JSONEncoder().encode(suspect)) ?? Data())
        }
    }
}

private extension WireReader {
    mutating func key() -> ProcessKey? {
        guard let seconds = number(Int64.self), let pid = number(Int32.self), let microseconds = number(Int32.self) else { return nil }
        return ProcessKey(pid: pid, seconds: seconds, microseconds: microseconds)
    }

    mutating func program() -> StartedProgram? {
        guard let bytes = raw() else { return nil }
        var own = WireReader(bytes)
        guard let path = own.text(), let signingID = own.optionalText(), let teamID = own.optionalText(), let isPlatformBinary = own.flag(),
              let codeHash = own.optionalText() else { return nil }
        return StartedProgram(path: path, signingID: signingID, teamID: teamID, isPlatformBinary: isPlatformBinary, codeHash: codeHash)
    }

    mutating func origin() -> ProcessNews.Origin? {
        guard let process = key(), let programs = list({ $0.program() }) else { return nil }
        return ProcessNews.Origin(process: process, programs: programs)
    }
}

public struct SuspectConnection: Sendable, Codable, Hashable {
    public var suspect: SuspectProcess
    public var connection: Connection

    public init(suspect: SuspectProcess, connection: Connection) { self.suspect = suspect; self.connection = connection }
}
