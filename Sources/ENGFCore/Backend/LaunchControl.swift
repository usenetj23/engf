import CryptoKit
import Darwin
import ENGFRust
import Foundation
import os

public struct LaunchRule: Sendable, Codable, Hashable, Identifiable {
    public enum Kind: String, Sendable, Codable, CaseIterable, Hashable {
        case codeHash, signingID, team

        public var title: String {
            switch self {
            case .codeHash: tr("Code Hash")
            case .signingID: tr("Signing Identifier")
            case .team: tr("Team")
            }
        }

        var wireCode: UInt8 {
            switch self { case .codeHash: 0; case .signingID: 1; case .team: 2 }
        }
    }

    public var id: UUID
    public var kind: Kind
    public var value: String
    public var teamID: String?
    public var name: String
    public var allow: Bool

    public init(id: UUID = UUID(), kind: Kind, value: String, teamID: String? = nil, name: String, allow: Bool = false) {
        self.id = id; self.kind = kind; self.value = value; self.teamID = teamID; self.name = name; self.allow = allow
    }

    public func hasSameContent(as other: LaunchRule) -> Bool { content == other.content }

    var content: Content { Content(kind: kind, value: value, teamID: teamID, allow: allow) }
    struct Content: Hashable { var kind: Kind; var value: String; var teamID: String?; var allow: Bool }

    var isPlausible: Bool {
        !value.isEmpty && value.utf8.count <= CaptureProcess.maximumReportedLength && (teamID?.utf8.count ?? 0) <= CaptureProcess.maximumReportedLength
            && name.utf8.count <= CaptureProcess.maximumReportedLength
    }

    public static func make(for app: AppIdentity, kind: Kind, allow: Bool, ownTeamID: String?, ownBundleID: String) -> Result<LaunchRule, LaunchRuleRefusal> {
        let signing = app.signing
        if signing.kind == .appleSystem { return .failure(.appleProgram) }
        let id = signing.identifier ?? app.bundleID
        if let ownTeamID, signing.teamID == ownTeamID, let id, id == ownBundleID || id.hasPrefix(ownBundleID + ".") { return .failure(.ownProgram) }
        switch kind {
        case .codeHash:
            guard let hash = signing.cdhash, hash.count == 40 else { return .failure(.noCodeHash) }
            return .success(LaunchRule(kind: kind, value: hash.lowercased(), name: app.name, allow: allow))
        case .signingID:
            guard signing.kind == .developerID, let team = signing.teamID, let id else { return .failure(.noTeam) }
            return .success(LaunchRule(kind: kind, value: id, teamID: team, name: app.name, allow: allow))
        case .team:
            guard signing.kind == .developerID, let team = signing.teamID else { return .failure(.noTeam) }
            return .success(LaunchRule(kind: kind, value: team, name: signing.signerName ?? team, allow: allow))
        }
    }
}

public enum LaunchRuleRefusal: Error, Sendable, Hashable {
    case appleProgram, ownProgram, noCodeHash, noTeam

    public var message: String {
        switch self {
        case .appleProgram: tr("Programs that are part of macOS always open.")
        case .ownProgram: tr("eNGF's own programs always open.")
        case .noCodeHash: tr("The program has no code signature to name it by.")
        case .noTeam: tr("Only a program signed with a Developer ID has a signing identifier and a team.")
        }
    }
}

public enum LaunchReason: UInt8, Sendable, Codable, Hashable {
    case off = 0, exempt, noRule, allowRule, denyRule
}

public struct LaunchVerdict: Sendable, Hashable {
    public var denies: Bool
    public var reason: LaunchReason
}

public final class LaunchPolicy: @unchecked Sendable {
    let config: CaptureAccessConfig
    private let policy: OpaquePointer?

    private static let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "launches")

    public init(_ config: CaptureAccessConfig) {
        self.config = config
        policy = RuleWire.written { $0.launchPolicy(config) }.read(engf_launch_new)
        if policy == nil { Self.log.error("the launch policy could not be read: every program opens") }
    }

    public func decidesDifferently(from other: LaunchPolicy) -> Bool {
        other.config.blocksLaunches != config.blocksLaunches || other.config.launchRules.map(\.content) != config.launchRules.map(\.content)
            || other.config.asksBeforeUnnotarized != config.asksBeforeUnnotarized
            || other.config.launchAllowances.map(\.content) != config.launchAllowances.map(\.content)
    }

    public static let appleOnlyPrefixes = ["/System/Library/", "/System/Applications/", "/System/iOSSupport/", "/System/Cryptexes/",
                                           "/System/DriverKit/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/Library/Apple/"]

    deinit { engf_launch_free(policy) }

    public func decide(codeHash: UnsafeRawBufferPointer?, signingID: UnsafeRawBufferPointer, teamID: UnsafeRawBufferPointer,
                       isPlatform: Bool, isValid: Bool, isProven: Bool) -> LaunchVerdict {
        let hash = codeHash.flatMap { $0.count == 20 ? $0.baseAddress?.assumingMemoryBound(to: UInt8.self) : nil }
        let out = engf_launch_decide(policy, hash, signingID.baseAddress?.assumingMemoryBound(to: UInt8.self), signingID.count,
                                     teamID.baseAddress?.assumingMemoryBound(to: UInt8.self), teamID.count, isPlatform, isValid, isProven)
        return LaunchVerdict(denies: out.denies, reason: LaunchReason(rawValue: out.reason) ?? .noRule)
    }

    public func decide(codeHash: String?, signingID: String?, teamID: String?, isPlatform: Bool, isValid: Bool = true, isProven: Bool = true) -> LaunchVerdict {
        let bytes = codeHash.flatMap { Self.bytes(hex: $0) }
        var id = signingID ?? "", team = teamID ?? ""
        return id.withUTF8 { idBytes in
            team.withUTF8 { teamBytes in
                let decide = { (hash: UnsafeRawBufferPointer?) in
                    self.decide(codeHash: hash, signingID: UnsafeRawBufferPointer(idBytes), teamID: UnsafeRawBufferPointer(teamBytes),
                                isPlatform: isPlatform, isValid: isValid, isProven: isProven)
                }
                return bytes.map { $0.withUnsafeBytes { decide($0) } } ?? decide(nil)
            }
        }
    }

    public func weakens(comparedTo old: LaunchPolicy) -> Bool { engf_launch_weakens(policy, old.policy) }

    public var asks: Bool { config.asksBeforeUnnotarized }

    public func check(codeHash: UnsafeRawBufferPointer?, signingID: UnsafeRawBufferPointer, teamID: UnsafeRawBufferPointer,
                      isPlatform: Bool, isValid: Bool, isProven: Bool, hasScript: Bool) -> LaunchCheck {
        let hash = codeHash.flatMap { $0.count == 20 ? $0.baseAddress?.assumingMemoryBound(to: UInt8.self) : nil }
        let code = engf_launch_question(policy, hash, signingID.baseAddress?.assumingMemoryBound(to: UInt8.self), signingID.count,
                                        teamID.baseAddress?.assumingMemoryBound(to: UInt8.self), teamID.count, isPlatform, isValid, isProven, hasScript)
        return LaunchCheck(rawValue: code) ?? .none
    }

    public func check(codeHash: String?, signingID: String?, teamID: String?, isPlatform: Bool, isValid: Bool = true, isProven: Bool = true, hasScript: Bool = false) -> LaunchCheck {
        let bytes = codeHash.flatMap { Self.bytes(hex: $0) }
        var id = signingID ?? "", team = teamID ?? ""
        return id.withUTF8 { idBytes in
            team.withUTF8 { teamBytes in
                let check = { (hash: UnsafeRawBufferPointer?) in
                    self.check(codeHash: hash, signingID: UnsafeRawBufferPointer(idBytes), teamID: UnsafeRawBufferPointer(teamBytes),
                               isPlatform: isPlatform, isValid: isValid, isProven: isProven, hasScript: hasScript)
                }
                return bytes.map { $0.withUnsafeBytes { check($0) } } ?? check(nil)
            }
        }
    }

    public func allowsFile(path: String, sha256: String) -> Bool {
        guard let hash = Self.bytes(hex: sha256, count: 32) else { return false }
        var path = path
        return path.withUTF8 { bytes in hash.withUnsafeBufferPointer { engf_launch_allows_file(policy, bytes.baseAddress, bytes.count, $0.baseAddress) } }
    }

    public func allowsStamp(path: String, stamp: String) -> Bool {
        var path = path, stamp = stamp
        return path.withUTF8 { bytes in stamp.withUTF8 { engf_launch_allows_stamp(policy, bytes.baseAddress, bytes.count, $0.baseAddress, $0.count) } }
    }

    static func bytes(hex: String, count: Int = 20) -> [UInt8]? {
        let digits = Array(hex.utf8)
        guard digits.count == 2 * count else { return nil }
        let bytes = stride(from: 0, to: digits.count, by: 2).compactMap { UInt8(String(decoding: digits[$0..<$0 + 2], as: UTF8.self), radix: 16) }
        return bytes.count == count ? bytes : nil
    }
}

public struct LaunchDenial: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var path: String
    public var signingID: String?
    public var teamID: String?
    public var startedBy: String?
    public var at: Date

    public init(id: UUID = UUID(), path: String, signingID: String? = nil, teamID: String? = nil, startedBy: String? = nil, at: Date) {
        self.id = id; self.path = path; self.signingID = signingID; self.teamID = teamID; self.startedBy = startedBy; self.at = at
    }

    var isPlausible: Bool {
        !path.isEmpty && path.utf8.count <= EndpointIPC.maximumPathLength && (startedBy?.utf8.count ?? 0) <= EndpointIPC.maximumPathLength
            && (signingID?.utf8.count ?? 0) <= EndpointIPC.maximumIdentifierLength && (teamID?.utf8.count ?? 0) <= EndpointIPC.maximumIdentifierLength
    }
}

public final class LaunchEngine: @unchecked Sendable {
    public static let reportInterval: TimeInterval = 60

    public struct Snapshot: Sendable {
        public let policy: LaunchPolicy
        public let generation: UInt64
    }

    private let current: OSAllocatedUnfairLock<Snapshot>
    private let lock = NSLock()
    private let recent = RecentReports(interval: reportInterval)
    private var reports = ReportQueue<LaunchDenial>()
    private var questions = ReportQueue<LaunchQuestion>()
    private let unquarantined = OSAllocatedUnfairLock(initialState: Set<String>())
    private static let maximumRemembered = 4096
    private let connected = OSAllocatedUnfairLock(initialState: false)
    public let reads = LaunchReadGate()

    public init(config: CaptureAccessConfig) { current = OSAllocatedUnfairLock(initialState: Snapshot(policy: LaunchPolicy(config), generation: 0)) }

    public var isAppConnected: Bool {
        get { connected.withLock { $0 } }
        set { connected.withLock { $0 = newValue } }
    }

    public func isKnownUnquarantined(_ key: String) -> Bool { unquarantined.withLock { $0.contains(key) } }

    public func rememberUnquarantined(_ key: String) {
        unquarantined.withLock {
            if $0.count >= Self.maximumRemembered { $0.removeAll(keepingCapacity: true) }
            $0.insert(key)
        }
    }

    public func noteQuestion(_ question: LaunchQuestion, at now: Date = Date()) {
        lock.withLock {
            guard recent.isDue("question|\(question.allowedWithoutApp)|\(question.path)|\(question.codeHash ?? question.sha256 ?? question.stamp ?? "")", at: now) else { return }
            questions.append(question)
        }
    }

    public func drainQuestions() -> [LaunchQuestion] { lock.withLock { questions.drain() } }

    public var policy: LaunchPolicy { snapshot.policy }
    public var snapshot: Snapshot { current.withLock { $0 } }

    public func isCurrent(_ generation: UInt64) -> Bool { current.withLock { $0.generation == generation } }

    @discardableResult
    public func update(config: CaptureAccessConfig) -> Bool {
        let next = LaunchPolicy(config)
        let old = snapshot
        let changed = next.decidesDifferently(from: old.policy)
        current.withLock { $0 = Snapshot(policy: next, generation: changed ? $0.generation &+ 1 : $0.generation) }
        return changed
    }

    public func noteDenied(_ denial: () -> LaunchDenial, key: String, at now: Date = Date()) {
        lock.withLock {
            guard recent.isDue(key, at: now) else { return }
            reports.append(denial())
        }
    }

    public func drain() -> [LaunchDenial] { lock.withLock { reports.drain() } }
    public var dropped: Int { lock.withLock { reports.dropped + questions.dropped } }
}

extension RuleWire {
    mutating func launchPolicy(_ config: CaptureAccessConfig) {
        flag(config.blocksLaunches)
        list(config.launchRules) { wire, rule in
            wire.byte(rule.kind.wireCode); wire.text(rule.value); wire.optionalText(rule.teamID); wire.flag(rule.allow)
        }
        flag(config.asksBeforeUnnotarized)
        list(config.launchAllowances) { wire, allowance in
            switch allowance.kind {
            case .program: wire.byte(0); wire.exactText(allowance.value); wire.optionalText(nil)
            case .file: wire.byte(1); wire.exactText(allowance.value); wire.optionalText(allowance.sha256)
            case .stamp: wire.byte(2); wire.exactText(allowance.value); wire.optionalText(allowance.stamp)
            }
        }
        optionalText(config.ownTeamID); text(config.ownBundleID)
    }
}
