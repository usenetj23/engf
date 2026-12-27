import Darwin
import Foundation
import OSLog
import Security

public final class AppIdentityResolver: @unchecked Sendable {
    private struct Instance: Hashable { var pid: Int32; var version: Int32 }
    private struct FileState: Equatable { var device: Int32; var inode: UInt64; var size: Int64; var seconds: Int; var nanoseconds: Int }
    private struct Starter: Hashable { var pid: Int32; var seconds: UInt64; var microseconds: UInt64; var hash: String; var status: UInt32 }

    private let lock = NSLock()
    private var files: [String: (state: FileState, identity: AppIdentity)] = [:]
    private var instances: [Instance: AppIdentity] = [:]
    private var starters: [Starter: ResponsibleApp] = [:]
    private let capacity: Int

    public init(capacity: Int) { self.capacity = max(16, capacity) }
    public convenience init() { self.init(capacity: 4096) }


    public func identity(pid: Int32, fallbackName: String) -> AppIdentity {
        guard let path = Self.executablePath(pid: pid) else { return Self.unreadable(fallbackName) }
        var identity = identity(executablePath: path)
        if let running = CodeSignature.kernelHash(pid: pid) { identity.signing.cdhash = running }
        return identity
    }

    public func identity(executablePath path: String) -> AppIdentity {
        let state = Self.state(of: path)
        if let state, let known = lock.withLock({ files[path] }), known.state == state { return known.identity }
        let place = BundlePlace(path: path)
        let signed = place.isTool ? place.url : place.innermostBundle ?? place.url
        var identity = BundlePlace.identity(path: path, signing: CodeSignature.onDisk(signed, fallback: place.url))
        if identity.signing.cdhash != nil, let running = Self.codeHash(executablePath: path) { identity.signing.cdhash = running }
        if let state {
            lock.withLock {
                if files.count >= capacity { files.removeAll(keepingCapacity: true) }
                files[path] = (state, identity)
            }
        }
        return identity
    }

    public func identity(auditToken token: audit_token_t, fallbackName: String) -> AppIdentity {
        let instance = Instance(pid: audit_token_to_pid(token), version: audit_token_to_pidversion(token))
        if let known = lock.withLock({ instances[instance] }) { return known }
        guard Self.canBeOpened(pid: instance.pid) else { return Self.unreadable(fallbackName) }
        var tokenBytes = token
        let attributes = [kSecGuestAttributeAudit: withUnsafeBytes(of: &tokenBytes) { Data($0) }] as CFDictionary
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else {
            guard Self.isCurrent(token), let path = Self.executablePath(pid: instance.pid) else { return Self.unreadable(fallbackName) }
            var identity = identity(executablePath: path)
            identity.signing.cdhash = CodeSignature.kernelHash(token: token)
            return Self.isCurrent(token) ? identity : Self.unreadable(fallbackName)
        }
        guard let path = Self.executablePath(pid: instance.pid), Self.isCurrent(token) else { return Self.unreadable(fallbackName) }
        var signing = CodeSignature.running(code)
        signing.cdhash = CodeSignature.kernelHash(token: token)
        let identity = BundlePlace.identity(path: path, signing: signing)
        lock.withLock {
            if instances.count >= capacity {
                instances = instances.filter { Self.isRunning(pid: $0.key.pid) }
                if instances.count >= capacity { instances.removeAll(keepingCapacity: true) }
            }
            instances[instance] = identity
        }
        return identity
    }

    func runningIdentity(pid: Int32) -> AppIdentity? {
        var code: SecCode?
        guard Self.canBeOpened(pid: pid), SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess,
              let code, let path = Self.executablePath(pid: pid) else { return nil }
        var signing = CodeSignature.running(code)
        signing.cdhash = CodeSignature.kernelHash(pid: pid)
        return BundlePlace.identity(path: path, signing: signing)
    }

    public func responsibleApp(for pid: Int32) -> ResponsibleApp? {
        guard let starterPID = ResponsibleProcess.pid(for: pid) else { return nil }
        return runningApp(pid: starterPID) { ResponsibleProcess.pid(for: pid) == starterPID }
    }

    public func line(of pid: Int32, book: ProcessBook, readsPrograms: Bool) -> (processes: [ProcessKey], programs: [ResponsibleApp]) {
        var processes: [ProcessKey] = [], programs: [ResponsibleApp] = []
        var next = pid
        while processes.count < ProcessTree.maximumDepth, next > 1, let (key, parent) = ProcessKey.read(pid: next) {
            processes.append(key)
            if readsPrograms {
                programs += book.programs(before: key, check: endedProgram)
                if parent > 1, let app = runningApp(pid: parent, isStill: { ProcessKey.read(pid: key.pid).map { $0.key == key && $0.parent == parent } ?? false }) {
                    programs.append(app)
                }
            }
            next = parent
        }
        var seen = Set<ResponsibleApp>()
        return (processes, Array(programs.filter { seen.insert($0).inserted }.prefix(ProcessTree.maximumDepth)))
    }

    private func endedProgram(_ program: StartedProgram) -> ResponsibleApp {
        guard !program.isPlatformBinary, let hash = program.codeHash, case let found = identity(executablePath: program.path), found.signing.cdhash == hash
        else { return program.unchecked }
        return ResponsibleApp(found)
    }

    private func runningApp(pid starterPID: Int32, isStill stillStarted: () -> Bool) -> ResponsibleApp? {
        let starter = Self.starter(pid: starterPID)
        if let starter, let known = lock.withLock({ starters[starter] }) {
            return stillStarted() && Self.starter(pid: starterPID) == starter ? known : nil
        }
        guard let identity = runningIdentity(pid: starterPID), stillStarted() else { return nil }
        let app = ResponsibleApp(identity)
        if let starter, Self.starter(pid: starterPID) == starter {
            lock.withLock {
                if starters.count >= capacity { starters.removeAll(keepingCapacity: true) }
                starters[starter] = app
            }
        }
        return app
    }

    private static func starter(pid: Int32) -> Starter? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size, let hash = CodeSignature.kernelHash(pid: pid),
              let status = CodeSignature.kernelStatus(pid: pid) else { return nil }
        return Starter(pid: pid, seconds: info.pbi_start_tvsec, microseconds: info.pbi_start_tvusec, hash: hash, status: status)
    }

    static func isCurrent(_ token: audit_token_t) -> Bool {
        switch CodeSignature.tokenState(token) {
        case .current: return true
        case .stale: return false
        case .unknown(let code):
            if loggedTokenFailure.withLock({ logged in defer { logged = true }; return !logged }) {
                Logger(subsystem: FilterIPC.extensionBundleID, category: "identity")
                    .error("checking an audit token failed with errno \(code, privacy: .public); its process is taken as current")
            }
            return true
        }
    }

    private static let loggedTokenFailure = OSAllocatedUnfairLock(initialState: false)

    private static func canBeOpened(pid: Int32) -> Bool { executablePath(pid: pid).map(CodeSignature.canBeOpened) ?? true }

    private static func unreadable(_ name: String) -> AppIdentity {
        AppIdentity(name: name, tileHex: BundlePlace.tileHex(for: name), path: "", signing: CodeSigning(kind: .unsigned), id: "process:\(name)")
    }

    private static func state(of path: String) -> FileState? {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        return FileState(device: info.st_dev, inode: info.st_ino, size: info.st_size, seconds: info.st_mtimespec.tv_sec,
                         nanoseconds: info.st_mtimespec.tv_nsec)
    }


    public static func programName(path: String) -> String {
        BundlePlace.identity(path: path, signing: CodeSigning(kind: .unsigned)).name
    }

    public static func executablePath(pid: Int32) -> String? {
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = buffer.withUnsafeMutableBytes { proc_pidpath(pid, $0.baseAddress, UInt32($0.count)) }
        return length > 0 ? String(decoding: buffer.prefix(Int(length)), as: UTF8.self) : nil
    }

    public static func isRunning(pid: Int32) -> Bool { kill(pid, 0) == 0 || errno == EPERM }

    public static func runningCodeHash(_ token: audit_token_t) -> String? { CodeSignature.kernelHash(token: token) }

    static func runningCodeHash(pid: Int32) -> String? { CodeSignature.kernelHash(pid: pid) }

    public static func codeHash(executablePath path: String) -> String? {
        let slices = CodeSignature.slices(of: path)
        if let running = slices.running { return CodeSignature.fileHash(path, slice: running) }
        return CodeSignature.fileHash(path, slice: nil)
    }

    public static func codeHashes(executablePath path: String) -> Set<String> {
        let offsets = CodeSignature.slices(of: path).offsets
        guard !offsets.isEmpty else { return Set([CodeSignature.fileHash(path, slice: nil)].compactMap { $0 }) }
        return Set(offsets.compactMap { CodeSignature.fileHash(path, slice: $0) })
    }

    static func codeSigning(for primary: URL, fallback: URL) -> CodeSigning { CodeSignature.onDisk(primary, fallback: fallback) }

    static func isBundledTool(_ url: URL, in application: URL, innerBundle: URL?) -> Bool {
        BundlePlace.isTool(url, in: application, innermostBundle: innerBundle)
    }

    public static func owningApplication(executablePath path: String) -> (bundleID: String, isMain: Bool)? { BundlePlace.owner(of: path) }

    static func tileHex(for key: String) -> String { BundlePlace.tileHex(for: key) }
}
