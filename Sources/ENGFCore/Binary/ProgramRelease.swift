import Foundation

public struct ProgramRelease: Sendable, Hashable {
    public struct Engine: Sendable, Hashable {
        public var name: String
        public var version: String
        public var product: NVDProduct
        public var package: String?
        public var title: String { "\(name) \(version)" }
    }

    public var name: String
    public var version: String?
    public var bundleID: String?
    public var engine: Engine?
    public var product: NVDProduct?

    public var package: String?

    public init(name: String, version: String?, bundleID: String? = nil, engine: Engine? = nil, product: NVDProduct? = nil, package: String? = nil) {
        (self.name, self.version, self.bundleID, self.engine, self.product, self.package) = (name, version, bundleID, engine, product, package)
    }

    public var isPublic = true

    public var title: String { version.map { "\(name) \($0)" } ?? stored("\(name) (version unknown)") }
    public var key: String { bundleID ?? name }

    public static func read(_ app: AppIdentity) -> ProgramRelease? {
        guard app.path.hasPrefix("/"), !isApple(app) else { return nil }
        return inBundle(app.path) ?? inNodeModules(app.path) ?? ProgramVersion.read(app).map(language) ?? inPackage(app.path) ?? inVersionFolder(app.path)
            ?? ProgramRelease(name: (app.path as NSString).lastPathComponent, version: nil, bundleID: app.bundleID)
    }

    public static func isApple(_ app: AppIdentity) -> Bool { app.signing.kind == .appleSystem || ProgramVersion.isInAppleFolder(app.path) }

    private static func language(_ program: ProgramVersion) -> ProgramRelease {
        ProgramRelease(name: program.product.title, version: program.version, product: program.product.nvd)
    }

    static func inBundle(_ path: String) -> ProgramRelease? {
        guard let end = path.range(of: ".app/Contents/") else { return nil }
        let bundle = path[..<end.lowerBound] + ".app/Contents/"
        guard let info = plist(bundle + "Info.plist") else { return nil }
        let id = info["CFBundleIdentifier"] as? String
        let stated = info["CFBundleShortVersionString"] as? String ?? info["CFBundleVersion"] as? String
        return ProgramRelease(name: (String(path[..<end.lowerBound]) as NSString).lastPathComponent, version: stated.flatMap(version), bundleID: id,
                              engine: engine(in: String(bundle), of: id))
    }

    private static func inPackage(_ path: String) -> ProgramRelease? {
        PackageOrigin.read(path: path).map { package in
            ProgramRelease(name: String(package.name.prefix { $0 != "@" }), version: version(String(package.version.prefix { $0 != "_" })))
        }
    }

    static func inNodeModules(_ path: String) -> ProgramRelease? {
        let place = Tool.npmPlace.read({ $0.exactText(path) }, { r in r.text().flatMap { folder in r.text().map { (folder: folder, name: $0) } } })
        guard let place, let stated = NPMPackage(place.name, in: place.folder), let found = stated.version else { return nil }
        for owner in stated.isBuild ? owners(of: place.name) : [] {
            guard let main = NPMPackage(owner, in: place.folder, build: place.name), main.hasBuild, !main.isPrivate, let version = main.version else { continue }
            return ProgramRelease(name: owner, version: version, package: owner)
        }
        var release = ProgramRelease(name: place.name, version: found)
        release.isPublic = !stated.isPrivate && !stated.isBuild
        release.package = release.isPublic ? place.name : nil
        return release
    }

    private struct NPMPackage {
        var version: String?
        var isPrivate, isBuild, hasBuild: Bool

        init?(_ name: String, in folder: String, build: String = "") {
            guard let bytes = PackageOrigin.contents(folder + name + "/package.json", limit: 1 << 20) else { return nil }
            let read = Tool.npmPackage.read({ $0.raw(bytes); $0.exactText(name); $0.exactText(build) }) { r -> (String?, Bool, Bool, Bool)? in
                guard let version = r.optionalText(), let isPrivate = r.flag(), let isBuild = r.flag(), let hasBuild = r.flag() else { return nil }
                return (version, isPrivate, isBuild, hasBuild)
            }
            guard let read else { return nil }
            (version, isPrivate, isBuild, hasBuild) = read
        }
    }

    static func owners(of name: String) -> [String] { Tool.npmOwners.read({ $0.exactText(name) }, { $0.texts() }) ?? [] }

    static func inVersionFolder(_ path: String) -> ProgramRelease? {
        let parts = path.split(separator: "/").map(String.init)
        guard let index = parts.lastIndex(of: "versions"), index > 0, index + 1 < parts.count, let found = version(parts[index + 1]) else { return nil }
        let isIts = index + 2 == parts.count || parts.last?.caseInsensitiveCompare(parts[index - 1]) == .orderedSame
        guard isIts, !parts[index - 1].hasPrefix("."), !(index == 2 && parts[0] == "Users") else { return nil }
        if parts[index - 1] == "claude" { return ProgramRelease(name: "Claude Code", version: found, package: "@anthropic-ai/claude-code") }
        return ProgramRelease(name: parts[index - 1], version: found)
    }

    private static func engine(in bundle: String, of id: String?) -> Engine? {
        if let info = plist(bundle + "Frameworks/Electron Framework.framework/Resources/Info.plist"),
           let found = (info["CFBundleVersion"] as? String).flatMap(version) {
            return Engine(name: "Electron", version: found, product: NVDProduct(vendor: "electronjs", product: "electron"), package: "electron")
        }
        guard id?.hasPrefix("org.mozilla.") != true, let bytes = PackageOrigin.contents(bundle + "Resources/platform.ini", limit: 64 << 10) else { return nil }
        let lines = String(decoding: bytes, as: UTF8.self).split(whereSeparator: \.isNewline)
        guard let found = lines.first(where: { $0.hasPrefix("Milestone=") }).flatMap({ version(String($0.dropFirst("Milestone=".count))) }) else { return nil }
        return Engine(name: "Firefox", version: found, product: NVDProduct(vendor: "mozilla", product: "firefox"), package: nil)
    }

    static func version(_ stated: String) -> String? { Tool.version.read({ $0.exactText(stated) }, { $0.text() }) }

    private static func plist(_ path: String) -> [String: Any]? {
        PackageOrigin.contents(path, limit: 1 << 20).flatMap { try? PropertyListSerialization.propertyList(from: Data($0), format: nil) as? [String: Any] }
    }
}
