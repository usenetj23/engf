import Darwin
import ENGFRust
import Foundation

public final class SignatureProof: @unchecked Sendable {
    public static let shared = SignatureProof()
    static let retryInterval: TimeInterval = 60

    private let lock = NSLock()
    private var proven = Latest<String, Bool>(limit: 4096), refused = Latest<String, TimeInterval>(limit: 1024)
    private let check: @Sendable (_ path: String, _ hash: String) -> Bool

    init(check: @escaping @Sendable (_ path: String, _ hash: String) -> Bool = { CodeSignature.onDisk($0, holding: $1)?.isVerified ?? false }) { self.check = check }

    public func known(flags: UInt32, isPlatform: Bool, hasTeam: Bool, category: @autoclosure () -> UInt32, hash: @autoclosure () -> String?,
                      at now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool? {
        guard CodeSigningFlags.isValid(flags) || CodeSigningFlags.isDebugged(flags) else { return false }
        switch engf_access_name_proof(isPlatform, hasTeam, isPlatform || !hasTeam ? 0 : category()) {
        case 0: return false
        case 1: return true
        default:
            return hash().map { known(hash: $0, at: now) } ?? false
        }
    }

    public func known(hash: String, at now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool? {
        lock.withLock {
            if proven[hash] != nil { return true }
            return refused[hash].flatMap { now - $0 < Self.retryInterval ? false : nil }
        }
    }

    public func check(path: String, hash: String, at now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        if lock.withLock({ proven[hash] != nil }) { return true }
        let isProven = check(path, hash)
        lock.withLock {
            if isProven { _ = proven.keep(true, for: hash) } else { _ = refused.keep(now, for: hash) }
        }
        return isProven
    }

    static func isVouched(isPlatform: Bool, hasTeam: Bool, category: UInt32?) -> Bool { engf_access_name_proof(isPlatform, hasTeam, category ?? 0) == 1 }

    public static func category(of token: audit_token_t) -> UInt32 { CodeSignature.kernelCategory(token: token) ?? 0 }

    static func known(_ token: audit_token_t, flags: UInt32, hasTeam: Bool) -> Bool? {
        shared.known(flags: flags, isPlatform: CodeSigningFlags.isPlatformBinary(flags), hasTeam: hasTeam, category: category(of: token),
                     hash: CodeSignature.kernelHash(token: token))
    }
}
