import ENGFRust
import Foundation

public enum CaptureAccessMode: String, Sendable, Codable, CaseIterable, Identifiable, Hashable {
    case off
    case monitor
    case enforce

    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .off: tr("Off")
        case .monitor: tr("Monitor Only")
        case .enforce: tr("Enforce")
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
        var path = path
        return path.withUTF8 { engf_access_is_apple_daemon($0.baseAddress, $0.count, isPlatformBinary, launchedByLaunchd, runsAsRoot) }
    }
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
    public var isNameProven: Bool?
    public var codeHash: String?

    public init(path: String, signingID: String? = nil, teamID: String? = nil, isPlatformBinary: Bool = false, pid: Int32? = nil,
                isHardenedRuntime: Bool = false, launchedByLaunchd: Bool = false, runsAsRoot: Bool = false,
                responsibility: CaptureResponsibility = .unknown, pathIsExact: Bool = true, isNameProven: Bool? = nil, codeHash: String? = nil) {
        self.path = path; self.signingID = signingID; self.teamID = teamID
        self.isPlatformBinary = isPlatformBinary; self.pid = pid
        self.isHardenedRuntime = isHardenedRuntime; self.launchedByLaunchd = launchedByLaunchd; self.runsAsRoot = runsAsRoot
        self.responsibility = responsibility; self.pathIsExact = pathIsExact; self.isNameProven = isNameProven; self.codeHash = codeHash
    }

    var key: String { [signingID ?? "", teamID ?? "", path].joined(separator: "|") }

    public var reported: CaptureProcess {
        var copy = self
        let cut = Self.cut(path)
        if cut != path { copy.path = cut; copy.pathIsExact = false; copy.codeHash = nil }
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

    public static func cut(_ text: String) -> String {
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
    public var place: String?

    public init(id: UUID = UUID(), signingID: String? = nil, teamID: String? = nil, path: String? = nil, allow: Bool, place: String? = nil) {
        self.id = id; self.signingID = signingID; self.teamID = teamID; self.path = path; self.allow = allow; self.place = place
    }

    public func matches(_ process: CaptureProcess) -> Bool {
        RuleWire.written { $0.accessRule(self); $0.process(process) }.read(engf_access_rule_matches)
    }

    var content: Content { Content(signingID: signingID, teamID: teamID, path: path, allow: allow, place: place) }
    struct Content: Hashable { var signingID, teamID, path: String?; var allow: Bool; var place: String? }
}

public struct CaptureAccessConfig: Sendable, Codable, Hashable {
    public static let maximumRules = 500
    public static let maximumEncodedSize = 1_000_000
    public static let maximumSizeOfRules = 900_000
    public static let maximumCanaries = 64

    public var mode: CaptureAccessMode
    public var rules: [CaptureAccessRule]
    public var ownTeamID: String?
    public var ownBundleID: String
    public var protectionMode: CaptureAccessMode
    public var systemNotices: Bool
    public var followsProcesses: Bool
    public var secretsMode: CaptureAccessMode
    public var secretRules: [CaptureAccessRule]
    public var asksAfterSecretRead: Bool
    public var watchesCanaries: Bool
    public var canaryPaths: [String]
    public var watchesAutostart: Bool
    public var blocksLaunches: Bool
    public var launchRules: [LaunchRule]
    public var asksBeforeUnnotarized: Bool
    public var launchAllowances: [LaunchAllowance]
    public var watchesTellingLaunches: Bool
    public var encryptionMode: CaptureAccessMode
    public var encryptionRules: [CaptureAccessRule]
    public var envFileMode: CaptureAccessMode
    public var envFileRules: [CaptureAccessRule]

    public init(mode: CaptureAccessMode = .off, rules: [CaptureAccessRule] = [], ownTeamID: String? = nil, ownBundleID: String,
                protectionMode: CaptureAccessMode = .off, systemNotices: Bool = false, followsProcesses: Bool = false,
                secretsMode: CaptureAccessMode = .off, secretRules: [CaptureAccessRule] = [], asksAfterSecretRead: Bool = false,
                watchesCanaries: Bool = false, canaryPaths: [String] = [], watchesAutostart: Bool = false,
                blocksLaunches: Bool = false, launchRules: [LaunchRule] = [], asksBeforeUnnotarized: Bool = false,
                launchAllowances: [LaunchAllowance] = [], watchesTellingLaunches: Bool = false,
                encryptionMode: CaptureAccessMode = .off, encryptionRules: [CaptureAccessRule] = [],
                envFileMode: CaptureAccessMode = .off, envFileRules: [CaptureAccessRule] = []) {
        self.mode = mode; self.rules = rules; self.ownTeamID = ownTeamID; self.ownBundleID = ownBundleID
        self.protectionMode = protectionMode; self.systemNotices = systemNotices; self.followsProcesses = followsProcesses
        self.secretsMode = secretsMode; self.secretRules = secretRules; self.asksAfterSecretRead = asksAfterSecretRead
        self.watchesCanaries = watchesCanaries; self.canaryPaths = canaryPaths; self.watchesAutostart = watchesAutostart
        self.blocksLaunches = blocksLaunches; self.launchRules = launchRules
        self.asksBeforeUnnotarized = asksBeforeUnnotarized; self.launchAllowances = launchAllowances
        self.watchesTellingLaunches = watchesTellingLaunches
        self.encryptionMode = encryptionMode; self.encryptionRules = encryptionRules
        self.envFileMode = envFileMode; self.envFileRules = envFileRules
    }

    enum CodingKeys: String, CodingKey {
        case mode, rules, ownTeamID, ownBundleID, protectionMode, systemNotices, followsProcesses, secretsMode, secretRules, asksAfterSecretRead
        case watchesCanaries, canaryPaths, watchesAutostart, blocksLaunches, launchRules, asksBeforeUnnotarized, launchAllowances
        case watchesTellingLaunches, encryptionMode, encryptionRules, envFileMode, envFileRules
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decode(CaptureAccessMode.self, forKey: .mode)
        rules = try c.decode([CaptureAccessRule].self, forKey: .rules)
        ownTeamID = try c.decodeIfPresent(String.self, forKey: .ownTeamID)
        ownBundleID = try c.decode(String.self, forKey: .ownBundleID)
        protectionMode = try c.decodeIfPresent(CaptureAccessMode.self, forKey: .protectionMode) ?? .off
        systemNotices = try c.decodeIfPresent(Bool.self, forKey: .systemNotices) ?? false
        followsProcesses = try c.decodeIfPresent(Bool.self, forKey: .followsProcesses) ?? false
        secretsMode = try c.decodeIfPresent(CaptureAccessMode.self, forKey: .secretsMode) ?? .off
        secretRules = try c.decodeIfPresent([CaptureAccessRule].self, forKey: .secretRules) ?? []
        asksAfterSecretRead = try c.decodeIfPresent(Bool.self, forKey: .asksAfterSecretRead) ?? false
        watchesCanaries = try c.decodeIfPresent(Bool.self, forKey: .watchesCanaries) ?? false
        canaryPaths = try c.decodeIfPresent([String].self, forKey: .canaryPaths) ?? []
        watchesAutostart = try c.decodeIfPresent(Bool.self, forKey: .watchesAutostart) ?? false
        blocksLaunches = try c.decodeIfPresent(Bool.self, forKey: .blocksLaunches) ?? false
        launchRules = try c.decodeIfPresent([LaunchRule].self, forKey: .launchRules) ?? []
        asksBeforeUnnotarized = try c.decodeIfPresent(Bool.self, forKey: .asksBeforeUnnotarized) ?? false
        launchAllowances = try c.decodeIfPresent([LaunchAllowance].self, forKey: .launchAllowances) ?? []
        watchesTellingLaunches = try c.decodeIfPresent(Bool.self, forKey: .watchesTellingLaunches) ?? false
        encryptionMode = try c.decodeIfPresent(CaptureAccessMode.self, forKey: .encryptionMode) ?? .off
        encryptionRules = try c.decodeIfPresent([CaptureAccessRule].self, forKey: .encryptionRules) ?? []
        envFileMode = try c.decodeIfPresent(CaptureAccessMode.self, forKey: .envFileMode) ?? .off
        envFileRules = try c.decodeIfPresent([CaptureAccessRule].self, forKey: .envFileRules) ?? []
    }

    public var isOff: Bool { mode == .off && protectionMode == .off && secretsMode == .off && !systemNotices && !followsProcesses && !watchesCanaries && !watchesAutostart
        && !blocksLaunches && !asksBeforeUnnotarized && !watchesTellingLaunches && encryptionMode == .off && envFileMode == .off }

    public init?(data: Data) {
        guard data.count <= Self.maximumEncodedSize,
              let decoded = try? JSONDecoder().decode(Self.self, from: data),
              decoded.rules.count <= Self.maximumRules, decoded.secretRules.count <= Self.maximumRules,
              decoded.encryptionRules.count <= Self.maximumRules, decoded.envFileRules.count <= Self.maximumRules,
              decoded.envFileRules.allSatisfy({ ($0.place?.utf8.count ?? 0) <= CaptureProcess.maximumReportedLength }),
              decoded.canaryPaths.count <= Self.maximumCanaries,
              decoded.launchRules.count <= Self.maximumRules, decoded.launchRules.allSatisfy(\.isPlausible),
              decoded.launchAllowances.count <= Self.maximumRules, decoded.launchAllowances.allSatisfy(\.isPlausible),
              decoded.canaryPaths.allSatisfy({ !$0.isEmpty && $0.utf8.count <= CaptureProcess.maximumReportedLength }) else { return nil }
        self = decoded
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
        AccessPolicy(config).capture(process)
    }
}

extension CaptureAccessConfig {
    public func appliesTheSamePolicy(as other: CaptureAccessConfig) -> Bool {
        mode == other.mode && protectionMode == other.protectionMode && systemNotices == other.systemNotices
            && followsProcesses == other.followsProcesses && secretsMode == other.secretsMode && asksAfterSecretRead == other.asksAfterSecretRead
            && watchesCanaries == other.watchesCanaries && canaryPaths == other.canaryPaths && watchesAutostart == other.watchesAutostart
            && blocksLaunches == other.blocksLaunches && launchRules.map(\.content) == other.launchRules.map(\.content)
            && asksBeforeUnnotarized == other.asksBeforeUnnotarized && launchAllowances.map(\.content) == other.launchAllowances.map(\.content)
            && watchesTellingLaunches == other.watchesTellingLaunches && encryptionMode == other.encryptionMode
            && encryptionRules.map(\.content) == other.encryptionRules.map(\.content)
            && envFileMode == other.envFileMode && envFileRules.map(\.content) == other.envFileRules.map(\.content)
            && rules.map(\.content) == other.rules.map(\.content) && secretRules.map(\.content) == other.secretRules.map(\.content)
    }

    public func contains(sameAs rule: CaptureAccessRule) -> Bool {
        rules.contains { $0.content == rule.content }
    }

    public func applies(_ rule: CaptureAccessRule, asListedIn listed: [CaptureAccessRule],
                        of list: KeyPath<CaptureAccessConfig, [CaptureAccessRule]> = \.rules) -> Bool {
        RuleWire.written { wire in
            wire.accessRule(rule)
            wire.list(self[keyPath: list]) { $0.accessRule($1) }
            wire.list(listed) { $0.accessRule($1) }
        }.read(engf_access_rule_applies)
    }

    public func weakens(comparedTo old: CaptureAccessConfig) -> Bool {
        AccessPolicy(self).weakens(comparedTo: AccessPolicy(old)) || LaunchPolicy(self).weakens(comparedTo: LaunchPolicy(old))
    }
}
