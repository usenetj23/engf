import Foundation

public enum CaptureAccessMode: String, Sendable, Codable, CaseIterable, Identifiable, Hashable {
    case off
    case monitor
    case enforce

    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .off: "Off"
        case .monitor: "Monitor Only"
        case .enforce: "Enforce"
        }
    }
}

public struct CaptureResponsible: Sendable, Codable, Hashable {
    public var path: String
    public var signingID: String?
    public var teamID: String?
    public var isPlatformBinary: Bool
    public var launchedByLaunchd: Bool
    public var runsAsRoot: Bool

    public init(path: String, signingID: String? = nil, teamID: String? = nil, isPlatformBinary: Bool = false,
                launchedByLaunchd: Bool = false, runsAsRoot: Bool = false) {
        self.path = path; self.signingID = signingID; self.teamID = teamID
        self.isPlatformBinary = isPlatformBinary; self.launchedByLaunchd = launchedByLaunchd; self.runsAsRoot = runsAsRoot
    }

    public var isAppleSystemProcess: Bool {
        isPlatformBinary && launchedByLaunchd && runsAsRoot && !path.contains(".app/")
            && !Self.runsOtherUsersCommands.contains(path)
    }

    public static let runsOtherUsersCommands: Set<String> = [
        "/usr/sbin/cron",
        "/usr/libexec/atrun",
        "/usr/sbin/sshd",
        "/usr/libexec/sshd-session",
        "/usr/libexec/sshd-keygen-wrapper",
        "/usr/libexec/tftpd",
        "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd",
    ]
}

public enum CaptureResponsibility: Sendable, Codable, Hashable {
    case itself
    case other(CaptureResponsible)
    case unknown
}

public struct CaptureProcess: Sendable, Codable, Hashable {
    public static let maximumReportedLength = 1024

    public var path: String
    public var signingID: String?
    public var teamID: String?
    public var isPlatformBinary: Bool
    public var pid: Int32?
    public var isHardenedRuntime: Bool
    public var launchedByLaunchd: Bool
    public var runsAsRoot: Bool
    public var responsibility: CaptureResponsibility
    public var pathIsExact: Bool

    public init(path: String, signingID: String? = nil, teamID: String? = nil, isPlatformBinary: Bool = false, pid: Int32? = nil,
                isHardenedRuntime: Bool = false, launchedByLaunchd: Bool = false, runsAsRoot: Bool = false,
                responsibility: CaptureResponsibility = .unknown, pathIsExact: Bool = true) {
        self.path = path; self.signingID = signingID; self.teamID = teamID
        self.isPlatformBinary = isPlatformBinary; self.pid = pid
        self.isHardenedRuntime = isHardenedRuntime; self.launchedByLaunchd = launchedByLaunchd; self.runsAsRoot = runsAsRoot
        self.responsibility = responsibility; self.pathIsExact = pathIsExact
    }

    var key: String { [signingID ?? "", teamID ?? "", path].joined(separator: "|") }

    public var reported: CaptureProcess {
        var copy = self
        let cut = Self.cut(path)
        if cut != path { copy.path = cut; copy.pathIsExact = false }
        copy.signingID = signingID.map(Self.cut)
        copy.teamID = teamID.map(Self.cut)
        if case .other(var responsible) = responsibility {
            responsible.path = Self.cut(responsible.path)
            responsible.signingID = responsible.signingID.map(Self.cut)
            responsible.teamID = responsible.teamID.map(Self.cut)
            copy.responsibility = .other(responsible)
        }
        return copy
    }

    static func cut(_ text: String) -> String {
        guard text.utf8.count > maximumReportedLength else { return text }
        var result = ""
        for character in text {
            guard result.utf8.count + String(character).utf8.count <= maximumReportedLength else { break }
            result.append(character)
        }
        return result
    }
}

public struct CaptureAccessRule: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var signingID: String?
    public var teamID: String?
    public var path: String?
    public var allow: Bool

    public init(id: UUID = UUID(), signingID: String? = nil, teamID: String? = nil, path: String? = nil, allow: Bool) {
        self.id = id; self.signingID = signingID; self.teamID = teamID; self.path = path; self.allow = allow
    }

    public func matches(_ process: CaptureProcess) -> Bool {
        guard signingID != nil || teamID != nil || path != nil else { return false }
        if let path, !process.pathIsExact || path != process.path { return false }
        if let teamID, teamID != process.teamID { return false }
        if let signingID {
            guard signingID == process.signingID else { return false }
            if teamID == nil, !process.isPlatformBinary { return false }
        }
        if allow, teamID != nil, path == nil, !process.isPlatformBinary, !process.isHardenedRuntime { return false }
        return true
    }

    var content: Content { Content(signingID: signingID, teamID: teamID, path: path, allow: allow) }
    struct Content: Hashable { var signingID, teamID, path: String?; var allow: Bool }
}

public struct CaptureAccessConfig: Sendable, Codable, Hashable {
    public static let maximumRules = 500
    public static let maximumEncodedSize = 1_000_000

    public var mode: CaptureAccessMode
    public var rules: [CaptureAccessRule]
    public var ownTeamID: String?
    public var ownBundleID: String

    public init(mode: CaptureAccessMode = .off, rules: [CaptureAccessRule] = [], ownTeamID: String? = nil, ownBundleID: String) {
        self.mode = mode; self.rules = rules; self.ownTeamID = ownTeamID; self.ownBundleID = ownBundleID
    }

    public init?(data: Data) {
        guard data.count <= Self.maximumEncodedSize,
              let decoded = try? JSONDecoder().decode(Self.self, from: data),
              decoded.rules.count <= Self.maximumRules else { return nil }
        self = decoded
    }

    func isOwn(_ process: CaptureProcess) -> Bool { isOwn(signingID: process.signingID, teamID: process.teamID) }

    func isOwn(signingID: String?, teamID: String?) -> Bool {
        guard let ownTeamID, teamID == ownTeamID, let id = signingID else { return false }
        return id == ownBundleID || id.hasPrefix(ownBundleID + ".")
    }
}

public enum CaptureAccessDecision: String, Sendable, Codable, Hashable { case allow, deny }

public enum CaptureAccessReason: String, Sendable, Codable, Hashable {
    case off, userRule, ownProgram, platformBinary, unknownProgram
    case untrustedLauncher
}

public struct CaptureAccessVerdict: Sendable, Hashable {
    public var decision: CaptureAccessDecision
    public var reason: CaptureAccessReason
    public var wouldDeny: Bool
    public var isNotable: Bool
}

public enum CaptureAccessPolicy {
    public static func evaluate(_ process: CaptureProcess, config: CaptureAccessConfig) -> CaptureAccessVerdict {
        guard config.mode != .off else {
            return CaptureAccessVerdict(decision: .allow, reason: .off, wouldDeny: false, isNotable: false)
        }
        let enforcing = config.mode == .enforce
        if let rule = config.rules.first(where: { $0.matches(process) }) {
            let denies = !rule.allow
            return CaptureAccessVerdict(decision: denies && enforcing ? .deny : .allow, reason: .userRule,
                                        wouldDeny: denies && !enforcing, isNotable: denies)
        }
        if config.isOwn(process) {
            return CaptureAccessVerdict(decision: .allow, reason: .ownProgram, wouldDeny: false, isNotable: false)
        }
        if process.isPlatformBinary {
            switch trust(ofPlatformBinary: process, config: config) {
            case .own: return CaptureAccessVerdict(decision: .allow, reason: .ownProgram, wouldDeny: false, isNotable: false)
            case .system: return CaptureAccessVerdict(decision: .allow, reason: .platformBinary, wouldDeny: false, isNotable: false)
            case .untrusted:
                return CaptureAccessVerdict(decision: enforcing ? .deny : .allow, reason: .untrustedLauncher,
                                            wouldDeny: !enforcing, isNotable: true)
            }
        }
        return CaptureAccessVerdict(decision: enforcing ? .deny : .allow, reason: .unknownProgram, wouldDeny: !enforcing, isNotable: true)
    }
}

extension CaptureAccessPolicy {
    enum PlatformTrust { case own, system, untrusted }

    static func trust(ofPlatformBinary process: CaptureProcess, config: CaptureAccessConfig) -> PlatformTrust {
        switch process.responsibility {
        case .itself:
            let selfResponsible = CaptureResponsible(path: process.path, isPlatformBinary: true,
                                                     launchedByLaunchd: process.launchedByLaunchd, runsAsRoot: process.runsAsRoot)
            return process.pathIsExact && selfResponsible.isAppleSystemProcess ? .system : .untrusted
        case .other(let responsible):
            if config.isOwn(signingID: responsible.signingID, teamID: responsible.teamID) { return .own }
            return responsible.isAppleSystemProcess && process.runsAsRoot ? .system : .untrusted
        case .unknown:
            return .untrusted
        }
    }
}

extension CaptureAccessConfig {
    public func appliesTheSamePolicy(as other: CaptureAccessConfig) -> Bool {
        mode == other.mode && rules.map(\.content) == other.rules.map(\.content)
    }

    public func contains(sameAs rule: CaptureAccessRule) -> Bool {
        rules.contains { $0.content == rule.content }
    }

    public func applies(_ rule: CaptureAccessRule, asListedIn listed: [CaptureAccessRule]) -> Bool {
        guard let here = rules.firstIndex(where: { $0.content == rule.content }) else { return false }
        let aheadInList = Set((listed.firstIndex { $0.content == rule.content }.map { listed[..<$0] } ?? [])
            .map(\.content))
        return rules[..<here].allSatisfy { $0.allow == rule.allow || aheadInList.contains($0.content) }
    }

    public func weakens(comparedTo old: CaptureAccessConfig) -> Bool {
        if mode.strictness < old.mode.strictness { return true }
        let oldContents = old.rules.map(\.content), newContents = rules.map(\.content)
        let oldSet = Set(oldContents), newSet = Set(newContents)
        if newContents.contains(where: { $0.allow && !oldSet.contains($0) }) { return true }
        if oldContents.contains(where: { !$0.allow && !newSet.contains($0) }) { return true }
        func order(_ list: [CaptureAccessRule.Content]) -> [CaptureAccessRule.Content: Int] {
            var first: [CaptureAccessRule.Content: Int] = [:]
            for (index, content) in list.enumerated() where first[content] == nil { first[content] = index }
            return first
        }
        let before = order(oldContents), after = order(newContents)
        for deny in oldSet where !deny.allow {
            for allow in oldSet where allow.allow {
                guard let d0 = before[deny], let a0 = before[allow], let d1 = after[deny], let a1 = after[allow] else { continue }
                if d0 < a0, a1 < d1 { return true }
            }
        }
        return false
    }
}

extension CaptureAccessMode {
    var strictness: Int {
        switch self {
        case .off: 0
        case .monitor: 1
        case .enforce: 2
        }
    }
}
