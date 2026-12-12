import Foundation

public struct CodeSigning: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable, Hashable { case developerID, appleSystem, adHoc, unsigned }
    public var kind: Kind
    public var signerName: String?
    public var teamID: String?
    public var cdhash: String?
    public var identifier: String?
    public var isDevelopment: Bool?

    public init(kind: Kind, signerName: String? = nil, teamID: String? = nil, cdhash: String? = nil, identifier: String? = nil) {
        self.kind = kind; self.signerName = signerName; self.teamID = teamID; self.cdhash = cdhash; self.identifier = identifier
    }

    public static let apple = CodeSigning(kind: .appleSystem)
    public static let adHoc = CodeSigning(kind: .adHoc)
    public static func developer(_ name: String, team: String? = nil) -> CodeSigning {
        CodeSigning(kind: .developerID, signerName: name, teamID: team)
    }

    public var summary: String {
        switch kind {
        case .developerID: "Developer ID: \(signerName ?? "unknown developer"), verified"
        case .appleSystem: "Apple system software, verified"
        case .adHoc: "Ad-hoc signature (unsigned developer tool)"
        case .unsigned: "Not signed"
        }
    }
    public var isVerified: Bool { kind == .developerID || kind == .appleSystem }
}

public struct ResponsibleApp: Sendable, Codable, Hashable {
    public var name: String
    public var bundleID: String?
    public var path: String
    public var signing: CodeSigning

    public init(name: String, bundleID: String?, path: String, signing: CodeSigning) {
        self.name = name; self.bundleID = bundleID; self.path = path; self.signing = signing
    }

    public var identity: AppIdentity { AppIdentity(name: name, bundleID: bundleID, path: path, signing: signing) }
}

public struct AppIdentity: Sendable, Codable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var letter: String
    public var tileHex: String
    public var bundleID: String?
    public var path: String
    public var helperName: String?
    public var helperBundleID: String?
    public var signing: CodeSigning
    public var groupNames: [String]
    public var containerBundleID: String?
    public var responsible: ResponsibleApp?
    public var startedByPath: String?
    public var script: ScriptRef?
    public var userID: UInt32?

    public init(name: String, letter: String? = nil, tileHex: String = "#8E8E93", bundleID: String? = nil, path: String,
                helperName: String? = nil, helperBundleID: String? = nil, signing: CodeSigning,
                groupNames: [String] = [], containerBundleID: String? = nil, id: String? = nil) {
        self.id = id ?? bundleID ?? path
        self.name = name
        self.letter = letter ?? String(name.first.map { Character($0.uppercased()) } ?? "?")
        self.tileHex = tileHex
        self.bundleID = bundleID
        self.path = path
        self.helperName = helperName
        self.helperBundleID = helperBundleID
        self.signing = signing
        self.groupNames = groupNames
        self.containerBundleID = containerBundleID
    }

    public static let kernel = AppIdentity(name: "macOS kernel", path: "/System/Library/Kernels/kernel",
                                           signing: CodeSigning(kind: .appleSystem), id: "process:kernel")

    public func ref(by identify: IdentifyBy = .signature) -> AppRef {
        let by = bundleID == nil || signing.kind == .adHoc || signing.kind == .unsigned ? IdentifyBy.path : identify
        return AppRef(name: name, letter: letter, tileHex: tileHex, bundleID: bundleID, teamID: signing.teamID, path: path,
                      identifyBy: by, pinnedHash: by == .path ? signing.cdhash : nil)
    }
}

public enum IdentifyBy: String, Sendable, Codable, Hashable, CaseIterable {
    case signature
    case path

    public var title: String { self == .signature ? "Code signature" : "Executable path" }
}

public struct AppRef: Sendable, Codable, Hashable {
    public var name: String
    public var letter: String
    public var tileHex: String
    public var bundleID: String?
    public var teamID: String?
    public var path: String?
    public var identifyBy: IdentifyBy
    public var pinnedHash: String?

    public init(name: String, letter: String? = nil, tileHex: String = "#8E8E93", bundleID: String? = nil, teamID: String? = nil,
                path: String? = nil, identifyBy: IdentifyBy = .signature, pinnedHash: String? = nil) {
        self.name = name
        self.letter = letter ?? String(name.first.map { Character($0.uppercased()) } ?? "?")
        self.tileHex = tileHex; self.bundleID = bundleID; self.teamID = teamID; self.path = path; self.identifyBy = identifyBy
        self.pinnedHash = pinnedHash
    }

    public func matches(_ app: AppIdentity) -> Bool {
        switch identifyBy {
        case .signature:
            guard let bundleID, let appBundle = app.bundleID, bundleID == appBundle || bundleID == app.helperBundleID else { return false }
            guard app.signing.isVerified else { return false }
            if let teamID { return teamID == app.signing.teamID }
            return app.signing.kind == .appleSystem
        case .path:
            guard let path else { return false }
            if VersionedPath.isPattern(path) {
                guard isVersion(app), let teamID else { return false }
                return app.signing.isVerified && app.signing.teamID == teamID
            }
            guard path == app.path else { return false }
            guard let pinnedHash else { return true }
            return app.signing.cdhash == pinnedHash
        }
    }

    public func contains(toolIn app: AppIdentity) -> Bool {
        identifyBy == .signature && bundleID != nil && bundleID == app.containerBundleID
    }

    public func isChangedProgram(_ app: AppIdentity) -> Bool {
        guard identifyBy == .path, let path, path == app.path, let pinnedHash else { return false }
        return app.signing.cdhash != pinnedHash
    }

    public func isVersion(_ app: AppIdentity) -> Bool {
        guard identifyBy == .path, pinnedHash == nil, let path, let star = path.utf8.firstIndex(of: UInt8(ascii: "*")),
              app.path.utf8.starts(with: path.utf8[..<star]), VersionedPath.isPattern(path) else { return false }
        return VersionedPath.pattern(for: app.path) == path
    }

    public func coversVersion(of other: AppRef) -> Bool {
        guard identifyBy == .path, let path, let star = path.utf8.firstIndex(of: UInt8(ascii: "*")), let theirs = other.path,
              theirs.utf8.starts(with: path.utf8[..<star]), VersionedPath.isPattern(path) else { return false }
        return VersionedPath.pattern(for: theirs) == path
    }

    public func isSameApp(as other: AppRef) -> Bool {
        if let a = bundleID, let b = other.bundleID { return a == b }
        if let a = path, let b = other.path { return a == b }
        return name == other.name
    }
}

public struct AppGroup: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var name: String
    public var members: [AppRef]
    public var scheduleID: UUID?
    public var machineID: String?

    public init(id: UUID = UUID(), name: String, members: [AppRef] = [], scheduleID: UUID? = nil, machineID: String? = nil) {
        self.id = id; self.name = name; self.members = members; self.scheduleID = scheduleID; self.machineID = machineID
    }

    public func contains(_ app: AppIdentity) -> Bool { members.contains { $0.matches(app) } }
}
