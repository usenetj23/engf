import Darwin
import EndpointSecurity
import ENGFCore
import Foundation
import os

protocol EndpointCapability: AnyObject {
    func start() -> EndpointClientState
    func stop()
}

final class EndpointClients: @unchecked Sendable {
    private static let retryInterval: TimeInterval = 10

    private let queue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".start")
    private let states = OSAllocatedUnfairLock(initialState: EndpointCapabilities())
    private let capture: CaptureClient
    private let protection: FileProtectionClient
    private let notices: SystemNoticeClient
    private let processes: ProcessTreeClient
    private let secrets: SecretClient
    private let canaries: CanaryClient
    private let autostart: AutostartClient
    private let launches: LaunchClient
    private let telling: TellingLaunchClient
    private let encryption: EncryptionClient
    private let envFiles: EnvFileClient
    private var wanted = CaptureAccessConfig(ownBundleID: "")
    private var retryPending = false

    init(capture: CaptureClient, protection: FileProtectionClient, notices: SystemNoticeClient, processes: ProcessTreeClient, secrets: SecretClient,
         canaries: CanaryClient, autostart: AutostartClient, launches: LaunchClient, telling: TellingLaunchClient,
         encryption: EncryptionClient, envFiles: EnvFileClient) {
        self.capture = capture; self.protection = protection; self.notices = notices; self.processes = processes; self.secrets = secrets
        self.canaries = canaries; self.autostart = autostart; self.launches = launches; self.telling = telling
        self.encryption = encryption; self.envFiles = envFiles
    }

    var capabilities: EndpointCapabilities { states.withLock { $0 } }

    @discardableResult
    func apply(_ config: CaptureAccessConfig) -> EndpointCapabilities {
        queue.sync {
            wanted = config
            return update()
        }
    }

    func refreshPlaces() {
        queue.async { [self] in
            let current = states.withLock { $0 }
            if current.protection == .running, protection.placesChanged {
                let state = protection.start()
                states.withLock { $0.protection = state }
            }
            if current.secrets == .running, secrets.placesChanged {
                let state = secrets.start()
                states.withLock { $0.secrets = state }
            }
            if current.canaries == .running, canaries.placesChanged {
                let state = canaries.start()
                states.withLock { $0.canaries = state }
            }
            if current.autostart == .running, autostart.placesChanged {
                let state = autostart.start()
                states.withLock { $0.autostart = state }
            }
            if current.encryption == .running, encryption.placesChanged {
                let state = encryption.start()
                states.withLock { $0.encryption = state }
            }
            if current.envFiles == .running, envFiles.placesChanged {
                let state = envFiles.start()
                states.withLock { $0.envFiles = state }
            }
            retryIfNeeded()
        }
    }

    @discardableResult
    private func update() -> EndpointCapabilities {
        let current = states.withLock { $0 }
        let next = EndpointCapabilities(
            capture: run(capture, wanted.mode != .off, current.capture),
            protection: run(protection, wanted.protectionMode != .off, current.protection),
            notices: run(notices, wanted.systemNotices, current.notices),
            processes: run(processes, wanted.followsProcesses, current.processes),
            secrets: run(secrets, wanted.secretsMode != .off, current.secrets),
            canaries: run(canaries, wanted.watchesCanaries, current.canaries, isStale: canaries.placesChanged),
            autostart: run(autostart, wanted.watchesAutostart, current.autostart),
            launches: run(launches, wanted.blocksLaunches || wanted.asksBeforeUnnotarized, current.launches),
            telling: run(telling, wanted.watchesTellingLaunches, current.telling),
            encryption: run(encryption, wanted.encryptionMode != .off, current.encryption),
            envFiles: run(envFiles, wanted.envFileMode != .off, current.envFiles))
        states.withLock { $0 = next }
        retryIfNeeded()
        return next
    }

    private func run(_ capability: EndpointCapability, _ isWanted: Bool, _ state: EndpointClientState?,
                     isStale: @autoclosure () -> Bool = false) -> EndpointClientState? {
        guard isWanted else {
            if state == .running { capability.stop() }
            return nil
        }
        return state == .running && !isStale() ? state : capability.start()
    }

    private func retryIfNeeded() {
        guard !retryPending, states.withLock({ $0.canRetry }) else { return }
        retryPending = true
        queue.asyncAfter(deadline: .now() + Self.retryInterval) { [self] in
            retryPending = false
            update()
        }
    }
}

enum ES {
    static let log = Logger(subsystem: EndpointIPC.extensionBundleID, category: "es")
    private static let timebase: mach_timebase_info_data_t = {
        var info = mach_timebase_info_data_t(); mach_timebase_info(&info); return info
    }()

    static func newClient(_ name: String, loss: EventLossCounter,
                          handler: @escaping @Sendable (OpaquePointer, UnsafePointer<es_message_t>) -> Void) -> Result<OpaquePointer, ClientFailure> {
        var client: OpaquePointer?
        let result = es_new_client(&client) { client, message in
            count(message, loss)
            handler(client, message)
        }
        if result == ES_NEW_CLIENT_RESULT_SUCCESS, let client { return .success(client) }
        log.error("es_new_client (\(name, privacy: .public)) failed: \(String(describing: result), privacy: .public)")
        return .failure(ClientFailure(state: EndpointClientState(newClientResult: result.rawValue)))
    }

    struct ClientFailure: Error { let state: EndpointClientState }

    static func subscribe(_ client: OpaquePointer, _ events: [es_event_type_t]) -> Bool {
        es_subscribe(client, events, UInt32(events.count)) == ES_RETURN_SUCCESS
    }

    private static func count(_ message: UnsafePointer<es_message_t>, _ loss: EventLossCounter) {
        guard message.pointee.version >= 4 else { return }
        let missing = loss.received(message.pointee.global_seq_num)
        if missing > 0 { log.error("the kernel dropped \(missing, privacy: .public) events") }
    }

    static func timeLeft(_ deadline: UInt64) -> UInt64 {
        let now = mach_absolute_time()
        guard deadline > now else { return 0 }
        return (deadline - now) * UInt64(timebase.numer) / UInt64(max(timebase.denom, 1))
    }

    static func text(_ token: es_string_token_t) -> (value: String, isExact: Bool) {
        guard let data = token.data, token.length > 0 else { return ("", true) }
        let bytes = UnsafeRawBufferPointer(start: data, count: token.length)
        if let exact = String(validating: bytes, as: UTF8.self) { return (exact, true) }
        return (String(decoding: bytes, as: UTF8.self), false)
    }

    static func nonEmpty(_ token: es_string_token_t) -> String? {
        let value = text(token).value
        return value.isEmpty ? nil : value
    }

    static func key(_ process: es_process_t) -> ProcessKey {
        ProcessKey(pid: audit_token_to_pid(process.audit_token), seconds: Int64(process.start_time.tv_sec), microseconds: process.start_time.tv_usec)
    }

    static func program(_ process: es_process_t) -> StartedProgram {
        let isNamed = process.is_platform_binary || process.team_id.length > 0
        return StartedProgram(path: CaptureProcess.cut(text(process.executable.pointee.path).value), signingID: isNamed ? nonEmpty(process.signing_id) : nil,
                              teamID: nonEmpty(process.team_id), isPlatformBinary: process.is_platform_binary, codeHash: hash(process))
    }

    static func path(of token: audit_token_t) -> String? {
        var token = token
        guard audit_token_to_pid(token) > 1 else { return nil }
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = proc_pidpath_audittoken(&token, &buffer, UInt32(buffer.count))
        return length > 0 ? String(decoding: buffer.prefix(Int(length)), as: UTF8.self) : nil
    }

    static func homes() -> [String] {
        var homes: [String] = []
        setpwent()
        defer { endpwent() }
        while let user = getpwent() {
            guard user.pointee.pw_uid >= 500, let directory = user.pointee.pw_dir, let real = realpath(directory, nil) else { continue }
            defer { free(real) }
            homes.append(String(cString: real))
        }
        return homes.filter { $0 != "/" && !$0.hasPrefix("/private/var/") && !$0.hasPrefix("/dev/") }
    }

    static func isRoot(_ token: audit_token_t) -> Bool {
        audit_token_to_euid(token) == 0 && audit_token_to_ruid(token) == 0
    }


    static func isNameProven(_ process: es_process_t, version: UInt32) -> Bool? {
        SignatureProof.shared.known(flags: process.codesigning_flags, isPlatform: process.is_platform_binary, hasTeam: process.team_id.length > 0,
                                    category: version >= 10 ? process.cs_validation_category.rawValue : SignatureProof.category(of: process.audit_token),
                                    hash: hash(process))
    }

    private static func prove(_ process: es_process_t, isNotice: Bool, within nanoseconds: UInt64, _ answer: @escaping @Sendable (_ isNamed: Bool?) -> Void) {
        let path = text(process.executable.pointee.path)
        let done: @Sendable (SignatureReads.Answer) -> Void = { proof in
            if !proof.isRead { log.error("a signature was not read (\(String(describing: proof), privacy: .public)): its names count for nothing") }
            answer(proof.isNamed(isNotice: isNotice))
        }
        guard path.isExact, !process.executable.pointee.path_truncated, let hash = hash(process) else { return done(.unreadable) }
        SignatureReads.shared.prove(path: path.value, hash: hash, isNotice: isNotice, within: nanoseconds, done)
    }

    static func withProof(of process: es_process_t, _ client: OpaquePointer, _ message: UnsafePointer<es_message_t>, hangs: () -> Bool,
                          _ answer: @escaping @Sendable (OpaquePointer, UnsafePointer<es_message_t>, _ isProven: Bool?) -> Void) {
        let known = isNameProven(process, version: message.pointee.version)
        guard known == nil, hangs() else { return answer(client, message, known) }
        es_retain_message(message)
        nonisolated(unsafe) let client = client, message = message
        prove(process, isNotice: false, within: EndpointDeadline.fallbackDelay(remaining: timeLeft(message.pointee.deadline))) { isNamed in
            answer(client, message, isNamed == true)
            es_release_message(message)
        }
    }

    static func withProof(notified message: UnsafePointer<es_message_t>, hangs: () -> Bool,
                          _ handle: @escaping @Sendable (UnsafePointer<es_message_t>, _ isProven: Bool?) -> Void) {
        let process = message.pointee.process.pointee, known = isNameProven(process, version: message.pointee.version)
        guard known == nil, hangs() else { return handle(message, known) }
        es_retain_message(message)
        nonisolated(unsafe) let message = message
        prove(process, isNotice: true, within: notifiedPatience) { isNamed in
            if let isNamed { handle(message, isNamed) }
            es_release_message(message)
        }
    }

    private static let notifiedPatience: UInt64 = 30_000_000_000

    private static func hash(_ process: es_process_t) -> String? {
        withUnsafeBytes(of: process.cdhash) { $0.contains { $0 != 0 } ? $0.map { String(format: "%02x", $0) }.joined() : nil }
    }

    static func describe(_ process: es_process_t, isNameProven: Bool?, responsibility: CaptureResponsibility = .unknown) -> CaptureProcess {
        let path = text(process.executable.pointee.path)
        return CaptureProcess(path: path.value, signingID: nonEmpty(process.signing_id), teamID: nonEmpty(process.team_id),
                              isPlatformBinary: process.is_platform_binary, pid: audit_token_to_pid(process.audit_token),
                              isHardenedRuntime: CodeSigningFlags.isHardened(process.codesigning_flags),
                              launchedByLaunchd: process.original_ppid == 1, runsAsRoot: isRoot(process.audit_token),
                              responsibility: responsibility, pathIsExact: path.isExact && !process.executable.pointee.path_truncated, isNameProven: isNameProven,
                              codeHash: isNameProven == nil && path.isExact && !process.executable.pointee.path_truncated ? hash(process) : nil)
    }
}
