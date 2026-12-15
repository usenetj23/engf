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
        self.id = id ?? bundleID.map { AppRef.isSimulatorPath(path) ? "simulator:" + $0 : $0 } ?? path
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

    public var isSimulator: Bool { AppRef.isSimulatorPath(path) }

    public var signingSummary: String { isSimulator ? "Simulator process. " + signing.summary : signing.summary }

    public func ref(by identify: IdentifyBy = .signature) -> AppRef {
        let by = bundleID == nil || signing.kind == .adHoc || signing.kind == .unsigned ? IdentifyBy.path : identify
        return AppRef(name: name, letter: letter, tileHex: tileHex, bundleID: bundleID, teamID: signing.teamID, path: path,
                      identifyBy: by, pinnedHash: by == .path && !isSealedSystemProgram ? signing.cdhash : nil,
                      signingIdentifier: by == .path && signing.isVerified ? signing.identifier : nil)
    }

    public var isSealedSystemProgram: Bool { signing.kind == .appleSystem && SealedSystemPath.contains(path) }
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
    public var signingIdentifier: String?

    public init(name: String, letter: String? = nil, tileHex: String = "#8E8E93", bundleID: String? = nil, teamID: String? = nil,
                path: String? = nil, identifyBy: IdentifyBy = .signature, pinnedHash: String? = nil, signingIdentifier: String? = nil) {
        self.name = name
        self.letter = letter ?? String(name.first.map { Character($0.uppercased()) } ?? "?")
        self.tileHex = tileHex; self.bundleID = bundleID; self.teamID = teamID; self.path = path; self.identifyBy = identifyBy
        self.pinnedHash = pinnedHash; self.signingIdentifier = signingIdentifier
    }

    static func isSimulatorPath(_ path: String) -> Bool {
        let system = "/Library/Developer/CoreSimulator/"
        if path.hasPrefix(system) { return true }
        let parts = path.split(separator: "/", maxSplits: 5, omittingEmptySubsequences: true)
        return parts.count >= 6 && parts[0] == "Users" && parts[2] == "Library" && parts[3] == "Developer" && parts[4] == "CoreSimulator"
    }

    public var isSimulator: Bool { path.map(Self.isSimulatorPath) ?? false }

    public func matches(_ app: AppIdentity) -> Bool {
        if identifyBy == .signature, isSimulator != app.isSimulator { return false }
        return matchesInEitherWorld(app)
    }

    public func matchesInEitherWorld(_ app: AppIdentity) -> Bool {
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
            guard let pinnedHash, !app.isSealedSystemProgram else { return true }
            return app.signing.cdhash == pinnedHash
        }
    }

    public func contains(toolIn app: AppIdentity) -> Bool {
        identifyBy == .signature && bundleID != nil && bundleID == app.containerBundleID
    }

    public func isChangedProgram(_ app: AppIdentity) -> Bool {
        guard identifyBy == .path, let path, path == app.path, let pinnedHash, !app.isSealedSystemProgram else { return false }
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
    public var category: String
    public var tags: [String]

    public static let maxTags = 32
    public static let maxTagLength = 40

    public init(id: UUID = UUID(), name: String, members: [AppRef] = [], scheduleID: UUID? = nil, machineID: String? = nil,
                category: String = "", tags: [String] = []) {
        self.id = id; self.name = name; self.members = members; self.scheduleID = scheduleID; self.machineID = machineID
        self.category = category.trimmingCharacters(in: .whitespacesAndNewlines)
        self.tags = Self.normalizedTags(tags)
    }

    private enum CodingKeys: String, CodingKey { case id, name, members, scheduleID, machineID, category, tags }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(id: try c.decode(UUID.self, forKey: .id), name: try c.decode(String.self, forKey: .name),
                  members: try c.decode([AppRef].self, forKey: .members),
                  scheduleID: try c.decodeIfPresent(UUID.self, forKey: .scheduleID),
                  machineID: try c.decodeIfPresent(String.self, forKey: .machineID),
                  category: try c.decodeIfPresent(String.self, forKey: .category) ?? "",
                  tags: try c.decodeIfPresent([String].self, forKey: .tags) ?? [])
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id); try c.encode(name, forKey: .name); try c.encode(members, forKey: .members)
        try c.encodeIfPresent(scheduleID, forKey: .scheduleID); try c.encodeIfPresent(machineID, forKey: .machineID)
        if !category.isEmpty { try c.encode(category, forKey: .category) }
        if !tags.isEmpty { try c.encode(tags, forKey: .tags) }
    }

    public static func normalizedTag(_ text: String) -> String {
        let folded = text.lowercased().split(whereSeparator: \.isWhitespace).joined(separator: " ")
        return String(folded.prefix(maxTagLength)).trimmingCharacters(in: .whitespaces)
    }

    public static func normalizedTags(_ tags: [String]) -> [String] {
        var seen = Set<String>(), kept: [String] = []
        for tag in tags {
            let n = normalizedTag(tag)
            if !n.isEmpty, seen.insert(n).inserted, kept.count < maxTags { kept.append(n) }
        }
        return kept
    }

    public func contains(_ app: AppIdentity) -> Bool { members.contains { $0.matches(app) } }
}

public enum SealedSystemPath {
    private static let folders = ["/System", "/usr", "/bin", "/sbin"]
    private static let firmlinksFile = "/usr/share/firmlinks"
    static let writable: [String] = {
        let known = ["/System/Volumes", "/usr/local", "/usr/libexec/cups", "/usr/share/snmp", "/System/Library/Caches",
                     "/System/Library/Assets", "/System/Library/AssetsV2", "/System/Library/PreinstalledAssets",
                     "/System/Library/PreinstalledAssetsV2", "/System/Library/Speech",
                     "/System/Library/CoreServices/CoreTypes.bundle/Contents/Library"]
        guard let text = try? String(contentsOfFile: firmlinksFile, encoding: .utf8) else { return known }
        let listed = text.split(separator: "\n").compactMap { line in line.split(separator: "\t").first.map(String.init) }
            .filter { $0.hasPrefix("/") }
        return Array(Set(known + listed))
    }()

    public static func contains(_ path: String) -> Bool {
        guard let path = normalized(path) else { return false }
        return folders.contains { path.hasPrefix($0 + "/") } && !writable.contains { path == $0 || path.hasPrefix($0 + "/") }
    }

    static func normalized(_ path: String) -> String? {
        guard path.hasPrefix("/") else { return nil }
        let parts = path.split(separator: "/", omittingEmptySubsequences: true).filter { $0 != "." }
        guard !parts.contains("..") else { return nil }
        return "/" + parts.joined(separator: "/")
    }
}
