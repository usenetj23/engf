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

public struct CaptureProcess: Sendable, Codable, Hashable {
    public var path: String
    public var signingID: String?
    public var teamID: String?
    public var isPlatformBinary: Bool
    public var pid: Int32?

    public init(path: String, signingID: String? = nil, teamID: String? = nil, isPlatformBinary: Bool = false, pid: Int32? = nil) {
        self.path = path; self.signingID = signingID; self.teamID = teamID
        self.isPlatformBinary = isPlatformBinary; self.pid = pid
    }

    var key: String { [signingID ?? "", teamID ?? "", path].joined(separator: "|") }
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
        if let path, path != process.path { return false }
        if let teamID, teamID != process.teamID { return false }
        if let signingID {
            guard signingID == process.signingID else { return false }
            if teamID == nil, !process.isPlatformBinary { return false }
        }
        return true
    }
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

    func isOwn(_ process: CaptureProcess) -> Bool {
        guard let ownTeamID, process.teamID == ownTeamID, let id = process.signingID else { return false }
        return id == ownBundleID || id.hasPrefix(ownBundleID + ".")
    }
}

public enum CaptureAccessDecision: String, Sendable, Codable, Hashable { case allow, deny }

public enum CaptureAccessReason: String, Sendable, Codable, Hashable {
    case off, userRule, ownProgram, platformBinary, unknownProgram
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
            return CaptureAccessVerdict(decision: .allow, reason: .platformBinary, wouldDeny: false, isNotable: false)
        }
        return CaptureAccessVerdict(decision: enforcing ? .deny : .allow, reason: .unknownProgram, wouldDeny: !enforcing, isNotable: true)
    }
}
