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
    private var code: KnownCode
    private var noticed: (@Sendable () -> Void)?
    private var remembering = Set<AppIdentity>()
    private let memory = DispatchQueue(label: "engf.known-code", qos: .utility)
    private let capacity: Int

    public static let shared = AppIdentityResolver()

    public init(capacity: Int) {
        self.capacity = max(16, capacity)
        code = KnownCode(limit: self.capacity)
    }

    public convenience init() { self.init(capacity: 4096) }


    public func identity(pid: Int32, fallbackName: String) -> AppIdentity {
        guard let path = Self.executablePath(pid: pid) else { return Self.unreadable(fallbackName) }
        let hash = CodeSignature.kernelHash(pid: pid), status = CodeSignature.kernelStatus(pid: pid)
        var identity = identity(executablePath: path)
        if hash != identity.signing.cdhash, hash != nil || status != nil {
            identity = unchecked(at: path, hash: hash, status: status, claim: CodeSignature.claimedSigner(pid: pid, token: nil), category: CodeSignature.kernelCategory(pid: pid, token: nil))
        }
        return settled(identity, pid: pid, token: nil, hash: hash ?? identity.signing.cdhash)
    }

    public func identity(executablePath path: String) -> AppIdentity {
        let state = Self.state(of: path)
        if let state, let known = lock.withLock({ files[path] }), known.state == state { return known.identity }
        let place = BundlePlace(path: path)
        let signed = place.isTool ? place.url : place.innermostBundle ?? place.url
        var identity = BundlePlace.identity(path: path, signing: CodeSignature.onDisk(signed, fallback: place.url))
        if let known = identity.signing.cdhash, let running = Self.codeHash(executablePath: path), running != known {
            identity.signing = CodeSignature.onDisk(path, holding: running) ?? CodeSigning(kind: .unsigned)
        }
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
        guard let path = Self.executablePath(pid: instance.pid) else {
            var identity = Self.unreadable(fallbackName)
            identity.signing.claimed = claim(on: identity.signing, pid: instance.pid, token: token, hash: CodeSignature.kernelHash(token: token))
            return identity
        }
        var tokenBytes = token
        let attributes = [kSecGuestAttributeAudit: withUnsafeBytes(of: &tokenBytes) { Data($0) }] as CFDictionary
        let hash = CodeSignature.kernelHash(token: token)
        let found = running(attributes, path: path, hash: hash, status: CodeSignature.kernelStatus(token: token),
                            kernel: { (CodeSignature.claimedSigner(pid: instance.pid, token: token), CodeSignature.kernelCategory(token: token)) })
        let identity = settled(found.identity, pid: instance.pid, token: token, hash: hash)
        guard Self.isCurrent(token) else { return Self.unreadable(fallbackName) }
        guard found.isKept else { return identity }
        lock.withLock {
            if instances.count >= capacity {
                instances = instances.filter { Self.isRunning(pid: $0.key.pid) }
                if instances.count >= capacity { instances.removeAll(keepingCapacity: true) }
            }
            instances[instance] = identity
        }
        return identity
    }

    private func running(_ attributes: CFDictionary, path: String, hash: String?, status: UInt32?, kernel: () -> (claim: ClaimedSigner?, category: UInt32?)) -> (identity: AppIdentity, isKept: Bool) {
        guard CodeSignature.canBeOpened(path, isRunning: true) else { return (BundlePlace.identity(path: path, signing: CodeSigning(kind: .unsigned)), false) }
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else {
            let told = kernel()
            return (unchecked(at: path, hash: hash, status: status, claim: told.claim, category: told.category), false)
        }
        let signing = CodeSignature.running(code)
        if signing.cdhash == hash || (hash == nil && signing.isVerified) { return (BundlePlace.identity(path: path, signing: signing), true) }
        let told = kernel(), identity = unchecked(at: path, hash: hash, status: status, claim: told.claim, category: told.category)
        return (identity, identity.signing.isVerified || identity.signing.isReplaced == true)
    }

    func unchecked(at path: String, hash: String?, status: UInt32?, claim: ClaimedSigner?, category: UInt32?) -> AppIdentity {
        var signing = CodeSigning(kind: .unsigned)
        if let hash, let found = CodeSignature.onDisk(path, holding: hash) {
            signing = found
            if found.isVerified, !CodeSigningFlags.isValid(status ?? 0) {
                signing = CodeSigning(kind: .unsigned, signerName: found.signerName, teamID: found.teamID, cdhash: hash)
                signing.claimed = ClaimedSigner(identifier: found.identifier, teamID: found.teamID, status: CodeSigningFlags.ofVerified(isApple: found.kind == .appleSystem))
            }
        } else if let hash, CodeSigningFlags.isValid(status ?? 0) {
            let (known, isSpoiled) = lock.withLock { (code.app(hash, at: path), code.isSpoiled(hash)) }
            if let known { return known }
            if let claim, !isSpoiled, Self.isUpdate(of: claim, category: category, to: identity(executablePath: path).signing) { signing.isReplaced = true }
        }
        return BundlePlace.identity(path: path, signing: signing)
    }

    static func isUpdate(of claim: ClaimedSigner, category: UInt32?, to file: CodeSigning) -> Bool {
        let isPlatform = CodeSigningFlags.isPlatformBinary(claim.status)
        guard file.isVerified, SignatureProof.isVouched(isPlatform: isPlatform, hasTeam: claim.teamID != nil, category: category) else { return false }
        return claim.teamID.map { $0 == file.teamID } ?? (file.kind == .appleSystem)
    }

    func settled(_ found: AppIdentity, pid: Int32, token: audit_token_t?, hash: String?) -> AppIdentity {
        var identity = found
        identity.signing.claimed = claim(on: found.signing, pid: pid, token: token, hash: hash)
        identity.signing.cdhash = hash
        guard let hash, found.signing.isVerified, found.signing.cdhash == hash, token != nil || CodeSignature.kernelHash(pid: pid) == hash else { return identity }
        let isKnown = lock.withLock { () -> Bool in
            guard code.app(hash, at: identity.path) == identity else { return false }
            code.keep(identity, for: hash)
            return true
        }
        if !isKnown { remember(identity, hash) }
        return identity
    }

    private func remember(_ identity: AppIdentity, _ hash: String) {
        guard lock.withLock({ remembering.insert(identity).inserted }) else { return }
        memory.async { [self] in
            let isStill = CodeSignature.onDisk(identity.path, holding: hash)?.isVerified == true
            let noticed = lock.withLock { () -> (@Sendable () -> Void)? in
                remembering.remove(identity)
                guard isStill else { return nil }
                code.keep(identity, for: hash)
                return self.noticed
            }
            noticed?()
        }
    }

    func settle() { memory.sync {} }

    private func claim(on found: CodeSigning, pid: Int32, token: audit_token_t?, hash: String?) -> ClaimedSigner? {
        guard !found.isVerified else { return nil }
        let isOfHash = found.cdhash == hash, told = CodeSignature.claimedSigner(pid: pid, token: token) ?? (isOfHash ? found.claimed : nil)
        guard let hash, token != nil || CodeSignature.kernelHash(pid: pid) == hash else { return told ?? hash.flatMap { hash in lock.withLock { code.signer(of: hash) } } }
        return lock.withLock {
            code.keep(claim: told, isSpoiled: isOfHash && found.claimed != nil, for: hash)
            return told ?? code.signer(of: hash)
        }
    }


    public func whenProgramIsNew(_ body: @escaping @Sendable () -> Void) { lock.withLock { noticed = body } }

    public func knownPrograms() -> Data? {
        let running = Self.runningCode()
        return lock.withLock { code.saved(running: running) }
    }

    public func restorePrograms(_ data: Data) {
        let running = Self.runningCode()
        lock.withLock {
            code.restore(data, running: running)
            instances = instances.filter(\.value.signing.isVerified)
            starters = starters.filter(\.value.signing.isVerified)
        }
    }

    private static func runningCode() -> [String: Set<String>] {
        var pids = [Int32](repeating: 0, count: Int(max(0, proc_listallpids(nil, 0))) + 64)
        let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
        return pids.prefix(Int(max(0, count))).reduce(into: [:]) { found, pid in
            if pid > 0, let hash = CodeSignature.kernelHash(pid: pid), let path = executablePath(pid: pid) { found[hash, default: []].insert(path) }
        }
    }

    func runningIdentity(pid: Int32) -> AppIdentity? {
        guard let path = Self.executablePath(pid: pid) else { return nil }
        let hash = CodeSignature.kernelHash(pid: pid)
        let found = running([kSecGuestAttributePid: pid] as CFDictionary, path: path, hash: hash, status: CodeSignature.kernelStatus(pid: pid),
                            kernel: { (CodeSignature.claimedSigner(pid: pid, token: nil), CodeSignature.kernelCategory(pid: pid, token: nil)) })
        return settled(found.identity, pid: pid, token: nil, hash: hash)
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
        guard !program.isPlatformBinary, let hash = program.codeHash, let signing = CodeSignature.onDisk(program.path, holding: hash) else { return program.unchecked }
        return ResponsibleApp(BundlePlace.identity(path: program.path, signing: signing))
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

    public static func isCurrent(_ token: audit_token_t) -> Bool {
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
