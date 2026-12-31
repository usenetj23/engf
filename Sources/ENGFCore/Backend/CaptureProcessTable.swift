import ENGFRust
import Foundation

public final class CaptureProcessTable: @unchecked Sendable {
    public static let capacity = 16_384
    public static let grace: TimeInterval = 5
    static let evictionBatch = 1_024

    private let lock = NSLock()
    private let table = engf_executions_new(capacity, grace, evictionBatch)

    public init() {}
    deinit { engf_executions_free(table) }

    public static var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    public func executed(pid: Int32, version: Int32, as program: CaptureResponsible, at now: TimeInterval = CaptureProcessTable.now) {
        note(pid, version, program, isLearned: false, now)
    }

    public func replaced(pid: Int32, version: Int32, at now: TimeInterval = CaptureProcessTable.now) {
        lock.withLock { engf_executions_replaced(table, pid, version, now) }
    }

    public func forked(child: Int32, childVersion: Int32, parent: Int32, parentVersion: Int32,
                       at now: TimeInterval = CaptureProcessTable.now) {
        lock.withLock { engf_executions_forked(table, child, childVersion, parent, parentVersion, now) }
    }

    public func exited(pid: Int32, version: Int32, at now: TimeInterval = CaptureProcessTable.now) {
        lock.withLock { engf_executions_exited(table, pid, version, now) }
    }

    public func learned(_ process: RunningProcess, at now: TimeInterval = CaptureProcessTable.now) {
        guard process.unchecked == nil else { return }
        note(process.pid, process.version, process.program, isLearned: true, now)
    }

    private func note(_ pid: Int32, _ version: Int32, _ program: CaptureResponsible, isLearned: Bool, _ now: TimeInterval) {
        let wire = RuleWire.written { $0.responsible(program) }
        lock.withLock { wire.read { engf_executions_note(table, pid, version, isLearned, $0, $1, now) } }
    }

    public func vouch(pid: Int32, as program: CaptureResponsible) {
        guard let version = KernelIdentity.read(pid: pid)?.version else { return forget(pid: pid) }
        vouch(pid: pid, version: version, as: program)
    }

    func vouch(pid: Int32, version: Int32, as program: CaptureResponsible) {
        let wire = RuleWire.written { $0.responsible(program) }
        lock.withLock { wire.read { engf_executions_vouch(table, pid, version, $0, $1) } }
    }

    public func forget(pid: Int32) { lock.withLock { engf_executions_vouch(table, pid, 0, nil, 0) } }

    public func lookup(pid: Int32, version: Int32, at now: TimeInterval = CaptureProcessTable.now) -> CaptureResponsible? {
        var found = WireReader(lock.withLock { WireReader.filled { engf_executions_find(table, pid, version, now, $0, $1) } })
        return found.responsible()
    }

    public var count: Int { lock.withLock { engf_executions_count(table, false) } }
    var storedCount: Int { lock.withLock { engf_executions_count(table, true) } }
}

private extension RuleWire {
    mutating func responsible(_ program: CaptureResponsible) {
        exactText(program.path); optionalExactText(program.signingID); optionalExactText(program.teamID)
        flag(program.isPlatformBinary); flag(program.launchedByLaunchd); flag(program.runsAsRoot)
    }
}

private extension WireReader {
    mutating func responsible() -> CaptureResponsible? {
        guard let path = text(), let signingID = optionalText(), let teamID = optionalText(),
              let isPlatformBinary = flag(), let launchedByLaunchd = flag(), let runsAsRoot = flag() else { return nil }
        return CaptureResponsible(path: path, signingID: signingID, teamID: teamID, isPlatformBinary: isPlatformBinary,
                                  launchedByLaunchd: launchedByLaunchd, runsAsRoot: runsAsRoot)
    }
}
