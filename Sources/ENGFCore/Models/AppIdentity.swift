import Foundation

public struct ClaimedSigner: Sendable, Codable, Hashable {
    public var identifier: String?
    public var teamID: String?
    public var status: UInt32

    public init(identifier: String?, teamID: String?, status: UInt32) { (self.identifier, self.teamID, self.status) = (identifier, teamID, status) }
}

public struct CodeSigning: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable, Hashable { case developerID, appleSystem, adHoc, unsigned }
    public var kind: Kind
    public var signerName: String?
    public var teamID: String?
    public var cdhash: String?
    public var identifier: String?
    public var isDevelopment: Bool?
    public var claimed: ClaimedSigner?
    public var isReplaced: Bool?

    public init(kind: Kind, signerName: String? = nil, teamID: String? = nil, cdhash: String? = nil, identifier: String? = nil) {
        (self.kind, self.signerName, self.teamID, self.cdhash, self.identifier) = (kind, signerName, teamID, cdhash, identifier)
    }

    public static let apple = CodeSigning(kind: .appleSystem)
    public static let adHoc = CodeSigning(kind: .adHoc)

    public static func developer(_ name: String, team: String? = nil) -> CodeSigning { .init(kind: .developerID, signerName: name, teamID: team) }

    public var summary: String { shown(storedSummary) }

    public var storedSummary: String {
        guard isVerified else { return kind == .adHoc ? Self.adHocSummary : Self.unsignedSummary }
        if kind == .appleSystem { return Self.appleSummary }
        return signerName.map { Self.developerSummary($0) } ?? Self.unnamedSummary
    }

    private static let adHocSummary = stored("Ad-hoc signature (unsigned developer tool)")
    private static let unsignedSummary = stored("Not signed")
    private static let appleSummary = stored("Apple system software, verified")
    private static let unnamedSummary = stored("Developer ID: unknown developer, verified")
    private static let developerSummary = StoredTemplate(stored("Developer ID: \(StoredTemplate.slot), verified"))

    public var isVerified: Bool { [.developerID, .appleSystem].contains(kind) }
}

public struct ResponsibleApp: Sendable, Codable, Hashable {
    public var name: String
    public var bundleID: String?
    public var path: String
    public var signing: CodeSigning
    public var containerBundleID: String?

    public init(name: String, bundleID: String?, path: String, signing: CodeSigning, containerBundleID: String? = nil) {
        (self.name, self.bundleID, self.path, self.signing) = (name, bundleID, path, signing)
        self.containerBundleID = containerBundleID
    }

    init(_ identity: AppIdentity) {
        self.init(name: identity.name, bundleID: identity.bundleID, path: identity.path, signing: identity.signing, containerBundleID: identity.containerBundleID)
    }

    public var identity: AppIdentity { AppIdentity(name: name, bundleID: bundleID, path: path, signing: signing, containerBundleID: containerBundleID) }
}

public struct AppIdentity: Sendable, Codable, Hashable, Identifiable {
    struct Fields: Sendable, Codable, Hashable {
        var id: String
        var name: String
        var letter: String
        var tileHex: String
        var bundleID: String?
        var path: String
        var helperName: String?
        var helperBundleID: String?
        var signing: CodeSigning
        var groupNames: [String]
        var containerBundleID: String?
        var responsible: ResponsibleApp?
        var startedByPath: String?
        var ancestors: [ResponsibleApp]?
        var script: ScriptRef?
        var userID: UInt32?
    }

    final class Storage: @unchecked Sendable {
        var fields: Fields
        init(_ fields: Fields) { self.fields = fields }
    }

    private mutating func update(_ change: (inout Fields) -> Void) {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(storage.fields) }
        change(&storage.fields)
    }

    private var storage: Storage

    public var id: String {
        get { storage.fields.id }
        set { update { $0.id = newValue } }
    }

    public var name: String {
        get { storage.fields.name }
        set { update { $0.name = newValue } }
    }

    public var letter: String {
        get { storage.fields.letter }
        set { update { $0.letter = newValue } }
    }

    public var tileHex: String {
        get { storage.fields.tileHex }
        set { update { $0.tileHex = newValue } }
    }

    public var bundleID: String? {
        get { storage.fields.bundleID }
        set { update { $0.bundleID = newValue } }
    }

    public var path: String {
        get { storage.fields.path }
        set { update { $0.path = newValue } }
    }

    public var helperName: String? {
        get { storage.fields.helperName }
        set { update { $0.helperName = newValue } }
    }

    public var helperBundleID: String? {
        get { storage.fields.helperBundleID }
        set { update { $0.helperBundleID = newValue } }
    }

    public var signing: CodeSigning {
        get { storage.fields.signing }
        set { update { $0.signing = newValue } }
    }

    public var groupNames: [String] {
        get { storage.fields.groupNames }
        set { update { $0.groupNames = newValue } }
    }

    public var containerBundleID: String? {
        get { storage.fields.containerBundleID }
        set { update { $0.containerBundleID = newValue } }
    }

    public var responsible: ResponsibleApp? {
        get { storage.fields.responsible }
        set { update { $0.responsible = newValue } }
    }

    public var startedByPath: String? {
        get { storage.fields.startedByPath }
        set { update { $0.startedByPath = newValue } }
    }

    public var ancestors: [ResponsibleApp]? {
        get { storage.fields.ancestors }
        set { update { $0.ancestors = newValue } }
    }

    public var script: ScriptRef? {
        get { storage.fields.script }
        set { update { $0.script = newValue } }
    }

    public var userID: UInt32? {
        get { storage.fields.userID }
        set { update { $0.userID = newValue } }
    }

    public init(from decoder: Decoder) throws { storage = Storage(try Fields(from: decoder)) }
    public func encode(to encoder: Encoder) throws { try storage.fields.encode(to: encoder) }

    public static func == (a: AppIdentity, b: AppIdentity) -> Bool { a.storage === b.storage || a.storage.fields == b.storage.fields }
    public func hash(into hasher: inout Hasher) { storage.fields.hash(into: &hasher) }

    func isShared(with other: AppIdentity) -> Bool { storage === other.storage }

    var sharedID: ObjectIdentifier { ObjectIdentifier(storage) }

    public init(name: String, letter: String? = nil, tileHex: String = "#8E8E93", bundleID: String? = nil, path: String,
                helperName: String? = nil, helperBundleID: String? = nil, signing: CodeSigning,
                groupNames: [String] = [], containerBundleID: String? = nil, id: String? = nil) {
        storage = Storage(Fields(
            id: id ?? bundleID.map { AppRef.isSimulatorPath(path) ? "simulator:" + $0 : $0 } ?? path,
            name: name, letter: letter ?? name.first.map { String($0).uppercased() } ?? "?", tileHex: tileHex,
            bundleID: bundleID, path: path, helperName: helperName, helperBundleID: helperBundleID, signing: signing,
            groupNames: groupNames, containerBundleID: containerBundleID))
    }

    public static let kernel = AppIdentity(name: "macOS kernel", path: "/System/Library/Kernels/kernel",
                                           signing: CodeSigning(kind: .appleSystem), id: "process:kernel")

    public var isSimulator: Bool { AppRef.isSimulatorPath(path) }

    public var signingSummary: String { isSimulator ? tr("Simulator process.") + " " + signing.summary : signing.summary }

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

    public var title: String { self == .signature ? tr("Code signature") : tr("Executable path") }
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
        (self.name, self.letter, self.tileHex) = (name, letter ?? name.first.map { String($0).uppercased() } ?? "?", tileHex)
        (self.bundleID, self.teamID, self.path, self.identifyBy) = (bundleID, teamID, path, identifyBy)
        (self.pinnedHash, self.signingIdentifier) = (pinnedHash, signingIdentifier)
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
        let keys: [(String?, String?)] = [(bundleID, other.bundleID), (path, other.path), (name, other.name)]
        guard let (mine, theirs) = keys.first(where: { $0.0 != nil && $0.1 != nil }) else { return false }
        return mine == theirs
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
        (self.id, self.name, self.members, self.scheduleID, self.machineID) = (id, name, members, scheduleID, machineID)
        self.category = category.trimmingCharacters(in: .whitespacesAndNewlines)
        self.tags = Self.normalizedTags(tags)
    }

    private enum CodingKeys: String, CodingKey { case id, name, members, scheduleID, machineID, category, tags }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        var (category, tags) = ("", [String]())
        try c.fill(&category, .category)
        try c.fill(&tags, .tags)
        self.init(id: try c.decode(UUID.self, forKey: .id), name: try c.decode(String.self, forKey: .name),
                  members: try c.decode([AppRef].self, forKey: .members), category: category, tags: tags)
        try c.fill(&scheduleID, .scheduleID)
        try c.fill(&machineID, .machineID)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(id, forKey: .id)
        try c.encode(name, forKey: .name)
        try c.encode(members, forKey: .members)
        try c.encodeIfPresent(scheduleID, forKey: .scheduleID)
        try c.encodeIfPresent(machineID, forKey: .machineID)
        try c.encodeIfPresent(category.isEmpty ? nil : category, forKey: .category)
        try c.encodeIfPresent(tags.isEmpty ? nil : tags, forKey: .tags)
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
    private static let protected = ["/System/Volumes/Preboot/Cryptexes/App", "/System/Volumes/Preboot/Cryptexes/OS", "/Library/Apple"]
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
        if protected.contains(where: { path.hasPrefix($0 + "/") }) { return true }
        return folders.contains { path.hasPrefix($0 + "/") } && !writable.contains { path == $0 || path.hasPrefix($0 + "/") }
    }

    static func normalized(_ path: String) -> String? {
        guard path.hasPrefix("/") else { return nil }
        let parts = path.split(separator: "/", omittingEmptySubsequences: true).filter { $0 != "." }
        guard !parts.contains("..") else { return nil }
        return "/" + parts.joined(separator: "/")
    }
}
