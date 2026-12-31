import ENGFRust
import Foundation

public struct ProgramVersion: Sendable, Hashable {
    public enum Product: UInt8, Sendable, CaseIterable {
        case python, node, openSSL, curl, openSSH

        public var title: String {
            switch self {
            case .python: "Python"
            case .node: "Node.js"
            case .openSSL: "OpenSSL"
            case .curl: "curl"
            case .openSSH: "OpenSSH"
            }
        }

        public var nvd: NVDProduct {
            switch self {
            case .python: NVDProduct(vendor: "python", product: "python")
            case .node: NVDProduct(vendor: "nodejs", product: "node.js")
            case .openSSL: NVDProduct(vendor: "openssl", product: "openssl")
            case .curl: NVDProduct(vendor: "haxx", product: "curl")
            case .openSSH: NVDProduct(vendor: "openbsd", product: "openssh")
            }
        }

        public var hasList: Bool { self != .openSSH }
    }

    public enum Installer: UInt8, Sendable, CaseIterable {
        case unknown, homebrew, macPorts, uv, pyenv, nvm, fnm, volta, mise, asdf

        public var replacesVersion: Bool { self == .homebrew || self == .macPorts || self == .uv }
    }

    public var product: Product
    public var version: String?
    public var installer: Installer
    public var package: String?

    public init(product: Product, version: String?, installer: Installer = .unknown, package: String? = nil) {
        (self.product, self.version, self.installer, self.package) = (product, version, installer, package)
    }

    public var title: String { version.map { "\(product.title) \($0)" } ?? stored("\(product.title) (version unknown)") }

    public static func read(_ app: AppIdentity) -> ProgramVersion? {
        guard app.path.hasPrefix("/"), app.signing.kind != .appleSystem else { return nil }
        guard !isInAppleFolder(app.path) else { return nil }
        return read(path: app.path, port: MacPortsRegistry.package(forPath: app.path).map { ($0.name, $0.version) },
                    stated: statedByFramework(app.path) ?? headerOfLanguage(app.path))
    }

    public static func isInAppleFolder(_ path: String) -> Bool {
        let folders = ["/System/", "/bin/", "/sbin/", "/Library/Apple/", "/Library/Developer/CommandLineTools/", "/Applications/Xcode"]
        return folders.contains { path.hasPrefix($0) } || (path.hasPrefix("/usr/") && !path.hasPrefix("/usr/local/"))
    }

    static func read(path: String, port: (name: String, version: String)? = nil, stated: String? = nil) -> ProgramVersion? {
        let path = Array(path.utf8), name = Array((port?.name ?? "").utf8), version = Array((port?.version ?? "").utf8), stated = Array((stated ?? "").utf8)
        var reader = WireReader(WireReader.filled { engf_flaws_program(path, path.count, name, name.count, version, version.count, stated, stated.count, $0, $1) })
        guard let product = reader.number(UInt8.self).flatMap(Product.init), let installer = reader.number(UInt8.self).flatMap(Installer.init),
              let found = reader.optionalText(), let package = reader.optionalText() else { return nil }
        return ProgramVersion(product: product, version: found, installer: installer, package: package)
    }

    static func headerOfLanguage(_ path: String) -> String? {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count > 2, let name = parts.last, parts[parts.count - 2] == "bin" else { return nil }
        let folder = parts.dropLast(2).joined(separator: "/") + "/include/"
        let header = name == "node" ? "node/node_version.h" : name.wholeMatch(of: /python3\.\d+t?/) != nil ? name + "/patchlevel.h" : nil
        return header.flatMap { PackageOrigin.contents(folder + $0, limit: 256 << 10) }.map { String(decoding: $0, as: UTF8.self) }
    }

    static func statedByFramework(_ path: String, root: String = "/Library/Frameworks/Python.framework/Versions/") -> String? {
        guard path.hasPrefix(root), let folder = path.dropFirst(root.count).split(separator: "/").first, folder != "..",
              let bytes = PackageOrigin.contents(root + folder + "/Resources/Info.plist", limit: 256 << 10),
              let plist = try? PropertyListSerialization.propertyList(from: Data(bytes), format: nil) as? [String: Any] else { return nil }
        return plist["CFBundleVersion"] as? String
    }

    public func updateCommand(for branch: FlawReport.Branch?) -> String? {
        switch installer {
        case .homebrew: return package.map { "brew upgrade \($0)" }
        case .macPorts: return package.map { "sudo port upgrade \($0)" }
        case .unknown: return nil
        case .uv: return branch.map { "uv python upgrade \($0.name)" }
        case .pyenv: return branch.map { "pyenv install \($0.latest)" }
        case .nvm: return branch.map { "nvm install \($0.latest)" }
        case .fnm: return branch.map { "fnm install \($0.latest)" }
        case .volta: return branch.map { "volta install node@\($0.latest)" }
        case .mise: return branch.map { "mise install \(product == .node ? "node" : "python")@\($0.latest)" }
        case .asdf: return branch.map { "asdf install \(product == .node ? "nodejs" : "python") \($0.latest)" }
        }
    }
}
