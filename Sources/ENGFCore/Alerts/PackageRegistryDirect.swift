import Foundation

public enum PackageRegistryDirect {
    static let registries: Set<String> = Set(ProfileTemplate.registryServices.compactMap(AgentServiceCatalog.service).flatMap(\.hosts))

    static let programs: Set<String> = [
        "npm", "npx", "pnpm", "pnpx", "yarn", "bun", "bunx", "pip", "pip3", "pipx", "uv", "uvx", "poetry", "pdm", "cargo", "go",
        "brew", "curl", "wget", "node", "ruby",
    ]

    public static let hoodLinks = ".hood/bin"

    public static func isHoodInstalled(home: String = FileManager.default.homeDirectoryForCurrentUser.path) -> Bool {
        var isFolder: ObjCBool = false
        return FileManager.default.fileExists(atPath: "\(home)/\(hoodLinks)", isDirectory: &isFolder) && isFolder.boolValue
    }

    static func isPackageManager(_ app: AppIdentity) -> Bool {
        let name = (app.path as NSString).lastPathComponent.lowercased()
        return programs.contains(name) || name.hasPrefix("python")
    }

    static func isThroughHood(_ app: AppIdentity) -> Bool {
        HoodName.matches(app.path) || HoodName.matches(app.startedByPath) || app.ancestors?.contains { HoodName.matches($0.path) } == true
            || app.responsible.map { HoodName.matches($0.path) } == true
    }

    static func isApplicationPath(_ path: String) -> Bool {
        guard let app = path.range(of: ".app/"), !path.contains("/Contents/Developer/") else { return false }
        return !path[..<app.lowerBound].contains(".framework/") && !TerminalApps.isTerminal(path: path)
    }

    static func belongsToAnApplication(_ app: AppIdentity) -> Bool {
        if isApplicationPath(app.path) { return true }
        if app.startedByPath.map(isApplicationPath) == true, !isTypedInAnEditor(app) { return true }
        guard let responsible = app.responsible, !TerminalApps.contains(responsible.signing) else { return false }
        return responsible.bundleID != nil || isApplicationPath(responsible.path)
    }

    private static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "tcsh", "csh", "fish", "nu"]

    static func isTypedInAnEditor(_ app: AppIdentity) -> Bool {
        guard let chain = app.ancestors, let first = chain.first(where: { isApplicationPath($0.path) }),
              let editor = chain.first(where: { TerminalApps.contains($0.signing) }),
              applicationFolder(first.path) == applicationFolder(editor.path) else { return false }
        return chain.prefix { !isApplicationPath($0.path) }.contains { shells.contains(($0.path as NSString).lastPathComponent) }
    }

    private static func applicationFolder(_ path: String) -> Substring? { path.range(of: ".app/").map { path[..<$0.lowerBound] } }

    public static func findings(connections: [Connection], isHoodInstalled: Bool) -> [SecurityAlert] {
        guard isHoodInstalled else { return [] }
        var byProgram: [String: [Connection]] = [:]
        for c in connections where c.direction == .outgoing && isPackageManager(c.app) && !isThroughHood(c.app)
            && !belongsToAnApplication(c.app) {
            guard let host = c.endpoint.host.map(DomainName.normalize), registries.contains(host) else { continue }
            byProgram[c.app.path, default: []].append(c)
        }
        return byProgram.map { path, conns in
            let name = conns.first?.app.name ?? (path as NSString).lastPathComponent
            let hosts = Set(conns.compactMap { $0.endpoint.host.map(DomainName.normalize) }).sorted().joined(separator: ", ")
            return SecurityAlert(kind: .packageRegistryDirect, severity: .info,
                                 message: "\(name) reached \(hosts) directly, not through hood, so the download was not checked",
                                 entity: "app:" + path, appNames: [name], occurredAt: conns.map(\.lastSeen).max() ?? .distantPast)
        }
    }
}

enum HoodName {
    static func matches(_ path: String?) -> Bool { path.map { ($0 as NSString).lastPathComponent == "hood" } ?? false }
}
