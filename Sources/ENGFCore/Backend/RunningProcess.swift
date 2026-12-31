import Darwin
import Foundation

public struct RunningProcess: Sendable, Hashable {
    public var pid: Int32
    public var version: Int32
    public var program: CaptureResponsible
    public var unchecked: UncheckedNames?

    public init(pid: Int32, version: Int32, program: CaptureResponsible, unchecked: UncheckedNames? = nil) {
        self.pid = pid; self.version = version; self.program = program; self.unchecked = unchecked
    }

    public static func all(claims: Bool = false) -> [RunningProcess] {
        let launchd = KernelIdentity.read(pid: 1)?.version
        return pids().compactMap { read(pid: $0, launchdVersion: launchd, claims: claims) }
    }

    public static func read(pid: Int32) -> RunningProcess? {
        read(pid: pid, launchdVersion: KernelIdentity.read(pid: 1)?.version, claims: false)
    }

    private static func read(pid: Int32, launchdVersion: Int32?, claims: Bool) -> RunningProcess? {
        guard pid > 0, let token = auditToken(pid: pid), audit_token_to_pid(token) == pid,
              let status = CodeSignature.kernelStatus(token: token), CodeSigningFlags.isValid(status),
              let path = path(of: token), let identity = KernelIdentity.read(pid: pid), let flags = processFlags(pid: pid),
              let after = auditToken(pid: pid) else { return nil }
        let version = audit_token_to_pidversion(token)
        guard identity.version == version, audit_token_to_pidversion(after) == version else { return nil }
        let teamID = CodeSignature.kernelTeamID(token: token)
        let isProven = claims ? true : SignatureProof.known(token, flags: status, hasTeam: teamID != nil)
        let isSetuid = flags & UInt32(PROC_FLAG_PSUGID) != 0
        let isRoot = audit_token_to_euid(token) == 0 && audit_token_to_ruid(token) == 0 && !isSetuid
        let named = CaptureResponsible(path: path, signingID: CodeSignature.kernelSigningID(token: token), teamID: teamID,
                                       isPlatformBinary: CodeSigningFlags.isPlatformBinary(status),
                                       launchedByLaunchd: launchdVersion != nil && identity.originalParentVersion == launchdVersion, runsAsRoot: isRoot)
        let unchecked = isProven == nil ? CodeSignature.kernelHash(token: token).map { UncheckedNames(named: named, codeHash: $0) } : nil
        return RunningProcess(pid: pid, version: version, program: isProven == true ? named : named.withoutNames, unchecked: unchecked)
    }

    private static func pids() -> [Int32] {
        let expected = proc_listallpids(nil, 0)
        guard expected > 0 else { return [] }
        var pids = [Int32](repeating: 0, count: Int(expected) + 256)
        let found = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.stride))
        return found > 0 ? Array(pids.prefix(Int(found))) : []
    }

    public static func auditToken(pid: Int32) -> audit_token_t? {
        var task = mach_port_name_t(MACH_PORT_NULL)
        guard task_name_for_pid(mach_task_self_, pid, &task) == KERN_SUCCESS else { return nil }
        defer { mach_port_deallocate(mach_task_self_, task) }
        var token = audit_token_t()
        var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
        let result = withUnsafeMutablePointer(to: &token) { pointer in
            pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(task, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? token : nil
    }

    private static func path(of token: audit_token_t) -> String? {
        var token = token
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = buffer.withUnsafeMutableBytes { proc_pidpath_audittoken(&token, $0.baseAddress, UInt32($0.count)) }
        return length > 0 ? String(validating: buffer.prefix(Int(length)), as: UTF8.self) : nil
    }

    private static func processFlags(pid: Int32) -> UInt32? {
        var info = proc_bsdshortinfo()
        let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size else { return nil }
        return info.pbsi_flags
    }
}

public struct UncheckedNames: Sendable, Hashable {
    public var named: CaptureResponsible
    public var codeHash: String

    public init(named: CaptureResponsible, codeHash: String) { self.named = named; self.codeHash = codeHash }

    public var program: CaptureResponsible { named.withoutNames }
}

private extension CaptureResponsible {
    var withoutNames: CaptureResponsible {
        var program = self
        program.signingID = nil; program.teamID = nil
        return program
    }
}

struct KernelIdentity {
    var version: Int32
    var originalParentVersion: Int32

    private static let flavor: Int32 = 17
    private static let size = 56
    private static let versionOffset = 32
    private static let originalParentVersionOffset = 36

    static func read(pid: Int32) -> KernelIdentity? {
        var bytes = [UInt8](repeating: 0, count: size)
        return bytes.withUnsafeMutableBytes { buffer in
            guard proc_pidinfo(pid, flavor, 0, buffer.baseAddress, Int32(size)) == Int32(size) else { return nil }
            return KernelIdentity(version: buffer.load(fromByteOffset: versionOffset, as: Int32.self),
                                  originalParentVersion: buffer.load(fromByteOffset: originalParentVersionOffset, as: Int32.self))
        }
    }
}

public enum CodeSigningFlags {
    private static let valid: UInt32 = 0x1
    private static let adHoc: UInt32 = 0x2
    private static let hard: UInt32 = 0x100
    private static let kill: UInt32 = 0x200
    private static let runtime: UInt32 = 0x10000
    private static let platformBinary: UInt32 = 0x4000000
    private static let debugged: UInt32 = 0x10000000

    public static func isValid(_ flags: UInt32) -> Bool { flags & valid != 0 }
    static func isDebugged(_ flags: UInt32) -> Bool { flags & debugged != 0 }
    static func isAdHoc(_ flags: UInt32) -> Bool { flags & adHoc != 0 }
    static func isPlatformBinary(_ flags: UInt32) -> Bool { flags & platformBinary != 0 }
    static func ofVerified(isApple: Bool) -> UInt32 { isApple ? valid | platformBinary : valid }

    public static func isHardened(_ flags: UInt32) -> Bool {
        isValid(flags) && flags & runtime != 0 && flags & (hard | kill) != 0
    }
}
