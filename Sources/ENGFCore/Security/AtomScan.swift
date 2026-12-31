import Darwin
import ENGFRust
import Foundation
import Security

public struct AtomScanReport: Sendable, Hashable {
    public enum Verdict: UInt8, Sendable, CaseIterable { case benign, dualUse, suspicious, hostile, unclear, rulesMissing, failed }

    public var sha256: String
    public var verdict: Verdict
    public var isReviewed = false
    public var reason: String?
    public var findings: [String] = []
    public var rulesAt: Date?

    public init(sha256: String, verdict: Verdict) { self.sha256 = sha256; self.verdict = verdict }

    init?(output: Data, exitCode: Int32, sha256: String) {
        let hash = Array(sha256.utf8)
        var reader = WireReader(Array(output).withUnsafeBufferPointer { bytes in
            WireReader.filled { engf_atomscan_read(bytes.baseAddress, bytes.count, exitCode, hash, hash.count, $0, $1) }
        })
        guard let verdict = reader.number(UInt8.self).flatMap(Verdict.init), let isReviewed = reader.flag(),
              let reason = reader.optionalText(), let findings = reader.list({ $0.text() }),
              let isDated = reader.flag(), let seconds = reader.number(Int64.self) else { return nil }
        self.init(sha256: sha256, verdict: verdict)
        (self.isReviewed, self.reason, self.findings) = (isReviewed, reason, findings)
        rulesAt = isDated ? Date(timeIntervalSince1970: TimeInterval(seconds)) : nil
    }

    public var title: String {
        switch verdict {
        case .benign: tr("Benign")
        case .dualUse: tr("Dual use")
        case .suspicious: tr("Suspicious")
        case .hostile: tr("Hostile")
        case .unclear: tr("No verdict")
        case .rulesMissing: tr("Rules incomplete")
        case .failed: tr("Scan failed")
        }
    }

    public var isWarning: Bool { [.dualUse, .suspicious, .hostile].contains(verdict) }
}

public enum AtomScanFailure: Error, Sendable, Equatable {
    case notInstalled
    case notTrusted(isQuarantined: Bool)
    case asRoot
    case timedOut
    case cancelled
    case notStarted
    case stoppedUnexpectedly
    case toolError
    case outputTooLong
    case unreadable

    public var message: String {
        switch self {
        case .notInstalled: tr("atomscan is not installed")
        case .notTrusted(isQuarantined: true):
            tr("eNGF runs only atomscan as signed and notarized by Atomdrift. macOS has not checked this download yet: open it once in Terminal.")
        case .notTrusted(isQuarantined: false):
            tr("eNGF runs only atomscan as signed and notarized by Atomdrift. This copy is not, or its notarization could not be confirmed on this Mac.")
        case .asRoot: tr("atomscan is never run as root")
        case .timedOut: tr("atomscan did not finish in \(Int(AtomScanner.timeLimit)) seconds")
        case .cancelled: tr("Scan cancelled")
        case .notStarted: tr("atomscan could not be started")
        case .stoppedUnexpectedly: tr("atomscan stopped unexpectedly")
        case .toolError: tr("atomscan stopped with an error. If its rules are not installed, run atomscan rules update in Terminal.")
        case .outputTooLong: tr("atomscan wrote more than eNGF reads (4 MB)")
        case .unreadable: tr("atomscan gave no answer about this file. It may have changed during the scan.")
        }
    }
}

public enum AtomScanner {
    public static let timeLimit: TimeInterval = 180
    static let terminateGrace: TimeInterval = 2
    static let outputCheckInterval: TimeInterval = 0.5
    static let maximumOutput = 4 << 20
    static let arguments = ["--offline", "-f", "json", "fs", "--"]

    static let sharedFolders = ["/usr/local/bin", "/opt/homebrew/bin"]

    static func candidates(home: String, shared: [String] = sharedFolders) -> [String] {
        (["\(home)/.cargo/bin", "\(home)/bin", "\(home)/.local/bin"] + shared).map { $0 + "/atomscan" }
    }

    static let developerRequirement = """
        identifier "atomscan" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] \
        and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "UHV34U7GVJ"
        """

    static func installed(home: String, shared: [String] = sharedFolders) -> [String] {
        var seen = Set<String>()
        return candidates(home: home, shared: shared).compactMap { candidate in
            guard let resolved = realpath(candidate, nil) else { return nil }
            defer { free(resolved) }
            let path = String(cString: resolved)
            var info = stat()
            guard stat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG, access(path, X_OK) == 0, seen.insert(path).inserted else { return nil }
            return path
        }
    }

    public static func locate(home: String = FileManager.default.homeDirectoryForCurrentUser.path) -> String? { installed(home: home).first }

    static func trusted(home: String, shared: [String] = sharedFolders) throws(AtomScanFailure) -> (path: String, cdhash: String) {
        let found = installed(home: home, shared: shared)
        guard !found.isEmpty else { throw .notInstalled }
        for path in found {
            if let cdhash = isTrusted(path) { return (path, cdhash) }
        }
        throw .notTrusted(isQuarantined: found.contains(where: isQuarantined))
    }

    static func isQuarantined(_ path: String) -> Bool { getxattr(path, "com.apple.quarantine", nil, 0, 0, 0) >= 0 }

    static func isTrusted(_ path: String) -> String? {
        var code: SecStaticCode?, requirement: SecRequirement?
        guard CodeSignature.canBeOpened(path), SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString("\(developerRequirement) and notarized" as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return nil }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate).union(.noNetworkAccess)
        guard SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess else { return nil }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, [], &information) == errSecSuccess,
              let unique = (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return nil }
        return CodeSignature.hex([UInt8](unique))
    }

    static func runsTrusted(pid: pid_t, cdhash: String) -> Bool {
        guard CodeSignature.kernelHash(pid: pid) == cdhash else { return false }
        var code: SecCode?, requirement: SecRequirement?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: NSNumber(value: pid)] as CFDictionary, [], &code) == errSecSuccess,
              let code, SecRequirementCreateWithString(developerRequirement as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    @concurrent public static func scan(file: String, sha256: String) async throws(AtomScanFailure) -> AtomScanReport {
        guard getuid() != 0, geteuid() != 0 else { throw .asRoot }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let executable = try trusted(home: home)
        let (output, exitCode) = try await run(executable, arguments + [file], home: home)
        if let report = AtomScanReport(output: output, exitCode: exitCode, sha256: sha256) { return report }
        throw exitCode == 1 ? .toolError : .unreadable
    }

    static func environment(home: String) -> [String: String] {
        ["HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "TMPDIR": NSTemporaryDirectory(), "LANG": "en_US.UTF-8",
         "NO_COLOR": "1", "SCAN_NO_UPDATE_CHECK": "1", "SCAN_NO_UPLOAD": "1"]
    }

    static func run(_ executable: (path: String, cdhash: String), _ arguments: [String], home: String,
                    verify: (pid_t, String) -> Bool = runsTrusted) async throws(AtomScanFailure) -> (Data, Int32) {
        let outPath = FileManager.default.temporaryDirectory.appendingPathComponent("engf-atomscan-\(UUID().uuidString)").path
        let output = open(outPath, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard output >= 0 else { throw .notStarted }
        defer { close(output); unlink(outPath) }
        guard let pid = spawnSuspended(executable.path, arguments, output: output, environment: environment(home: home)) else { throw .notStarted }
        let child = Child(pid: pid)
        if !verify(pid, executable.cdhash) { child.stop(.notTrusted(isQuarantined: false)) }
        child.resume()
        child.watch(output: output, timeLimit: timeLimit)
        let status = await withTaskCancellationHandler {
            await child.wait()
        } onCancel: {
            child.stop(.cancelled)
        }
        if let reason = child.reason { throw reason }
        guard status & 0x7f == 0 else { throw .stoppedUnexpectedly }
        var data = Data(count: maximumOutput + 1)
        let count = data.withUnsafeMutableBytes { pread(output, $0.baseAddress, $0.count, 0) }
        guard count >= 0 else { throw .unreadable }
        guard count <= maximumOutput else { throw .outputTooLong }
        return (data.prefix(count), (status >> 8) & 0xff)
    }

    private static func spawnSuspended(_ path: String, _ arguments: [String], output: Int32, environment: [String: String]) -> pid_t? {
        var actions: posix_spawn_file_actions_t?, attributes: posix_spawnattr_t?
        guard posix_spawn_file_actions_init(&actions) == 0 else { return nil }
        defer { posix_spawn_file_actions_destroy(&actions) }
        guard posix_spawnattr_init(&attributes) == 0 else { return nil }
        defer { posix_spawnattr_destroy(&attributes) }
        var noSignals = sigset_t(), allSignals = sigset_t()
        sigemptyset(&noSignals)
        sigfillset(&allSignals)
        let flags = POSIX_SPAWN_START_SUSPENDED | POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF
        guard posix_spawnattr_setflags(&attributes, Int16(flags)) == 0, posix_spawnattr_setsigmask(&attributes, &noSignals) == 0,
              posix_spawnattr_setsigdefault(&attributes, &allSignals) == 0,
              posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0,
              posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO) == 0,
              posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0,
              posix_spawn_file_actions_addchdir_np(&actions, NSTemporaryDirectory()) == 0 else { return nil }
        let argv = ([path] + arguments).map { strdup($0) } + [nil]
        let envp = environment.map { strdup("\($0.key)=\($0.value)") } + [nil]
        defer { (argv + envp).forEach { free($0) } }
        var pid: pid_t = 0
        return posix_spawn(&pid, path, &actions, &attributes, argv, envp) == 0 ? pid : nil
    }

    private final class Child: @unchecked Sendable {
        let pid: pid_t
        private let lock = NSLock()
        private var stopReason: AtomScanFailure?
        private var hasEnded = false

        init(pid: pid_t) { self.pid = pid }

        var reason: AtomScanFailure? { lock.withLock { stopReason } }

        private func signal(_ number: Int32) { lock.withLock { if !hasEnded { kill(pid, number) } } }

        func resume() { signal(SIGCONT) }

        func stop(_ why: AtomScanFailure) {
            let isFirst = lock.withLock {
                guard stopReason == nil else { return false }
                stopReason = why
                return true
            }
            guard isFirst else { return }
            signal(SIGTERM)
            signal(SIGCONT)
            DispatchQueue.global().asyncAfter(deadline: .now() + AtomScanner.terminateGrace) { [self] in signal(SIGKILL) }
        }

        func watch(output: Int32, timeLimit: TimeInterval) {
            DispatchQueue.global().asyncAfter(deadline: .now() + timeLimit) { [self] in stop(.timedOut) }
            let timer = DispatchSource.makeTimerSource(queue: .global())
            timer.schedule(deadline: .now() + AtomScanner.outputCheckInterval, repeating: AtomScanner.outputCheckInterval)
            timer.setEventHandler { [self] in
                var info = stat()
                if lock.withLock({ hasEnded }) { timer.cancel(); return }
                if fstat(output, &info) == 0, info.st_size > AtomScanner.maximumOutput { stop(.outputTooLong) }
            }
            timer.resume()
        }

        private static let pollInterval: useconds_t = 50_000

        private static func hasEnded(_ pid: pid_t) -> Bool {
            var info = siginfo_t()
            guard waitid(P_PID, id_t(pid), &info, WEXITED | WNOWAIT) == 0 else { return errno != EINTR }
            return [CLD_EXITED, CLD_KILLED, CLD_DUMPED].contains(info.si_code)
        }

        func wait() async -> Int32 {
            await withCheckedContinuation { (continuation: CheckedContinuation<Int32, Never>) in
                let pid = pid
                Thread.detachNewThread { [self] in
                    while !Self.hasEnded(pid) { usleep(Self.pollInterval) }
                    lock.withLock { hasEnded = true }
                    var status: Int32 = 0
                    while waitpid(pid, &status, 0) == -1, errno == EINTR {}
                    continuation.resume(returning: status)
                }
            }
        }
    }
}
