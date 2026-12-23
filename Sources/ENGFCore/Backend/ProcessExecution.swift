import Darwin
import Foundation

public struct ProcessExecution: Sendable, Hashable {
    public let pid: Int32
    public let version: Int32

    public init(pid: Int32, version: Int32) {
        self.pid = pid; self.version = version
    }

    public func users() -> (real: uid_t, effective: uid_t)? {
        guard let token = RunningProcess.auditToken(pid: pid), audit_token_to_pid(token) == pid,
              audit_token_to_pidversion(token) == version else { return nil }
        return (audit_token_to_ruid(token), audit_token_to_euid(token))
    }

    public enum State: Sendable { case ended, running, stopped }

    public var state: State {
        guard users() != nil else { return .ended }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size && info.pbi_status == UInt32(SSTOP) ? .stopped : .running
    }

    public func terminate() -> Int32 { signal(SIGTERM) }

    public func signal(_ number: Int32) -> Int32 {
        var token = audit_token_t()
        token.val.5 = UInt32(bitPattern: pid)
        token.val.7 = UInt32(bitPattern: version)
        return proc_signal_with_audittoken(&token, number)
    }
}

public enum QuitRefusal: Sendable, Hashable {
    case unknownExecution
    case system
    case appleProgram
    case ownProgram
}

public enum QuitPolicy {
    public static func refusal(app: AppIdentity, pid: Int32?, pidVersion: Int32?, ownPID: Int32, ownTeamID: String?,
                               ownBundleID: String, ownBundlePath: String) -> QuitRefusal? {
        guard let pid, pidVersion != nil else { return .unknownExecution }
        if pid <= 1 || pid == ownPID { return .system }
        if app.signing.kind == .appleSystem { return .appleProgram }
        let id = app.bundleID ?? app.signing.identifier ?? ""
        let isOwnTeam = ownTeamID != nil && app.signing.teamID == ownTeamID
        if isOwnTeam && (id == ownBundleID || id.hasPrefix(ownBundleID + ".")) { return .ownProgram }
        if !ownBundlePath.isEmpty, app.path.hasPrefix(ownBundlePath + "/") { return .ownProgram }
        return nil
    }
}
