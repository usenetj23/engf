import ENGFRust
import Foundation

struct BundlePlace {
    let url: URL
    private let components: [String]
    private let applicationDepth: Int?
    private let bundleDepth: Int?

    private static let bundleKinds: Set<String> = ["app", "xpc", "appex", "systemextension", "bundle", "plugin"]
    private static let toolFolders: Set<String> = ["Developer", "Resources"]

    init(_ url: URL) {
        self.url = url
        components = url.pathComponents
        var application: Int?, bundle: Int?
        for (index, component) in components.enumerated().dropFirst() {
            let kind = (component as NSString).pathExtension.lowercased()
            if kind == "app", application == nil { application = index + 1 }
            if Self.bundleKinds.contains(kind) { bundle = index + 1 }
        }
        applicationDepth = application
        bundleDepth = bundle
    }

    init(path: String) { self.init(URL(fileURLWithPath: path)) }

    private func folder(_ depth: Int) -> URL {
        URL(fileURLWithPath: NSString.path(withComponents: Array(components.prefix(depth))), isDirectory: true)
    }

    var application: URL? { applicationDepth.map(folder) }
    var innermostBundle: URL? { bundleDepth.map(folder) }

    var isTool: Bool {
        guard let applicationDepth, let bundleDepth else { return false }
        return Self.isTool(components, applicationDepth: applicationDepth, bundleDepth: bundleDepth)
    }

    private static func isTool(_ components: [String], applicationDepth: Int, bundleDepth: Int?) -> Bool {
        let inside = components.dropFirst(applicationDepth)
        guard inside.first == "Contents", let folder = inside.dropFirst().first, toolFolders.contains(folder) else { return false }
        return bundleDepth == applicationDepth
    }

    static func isTool(_ url: URL, in application: URL, innermostBundle: URL?) -> Bool {
        let applicationDepth = application.pathComponents.count
        let bundleDepth = innermostBundle.flatMap { $0.pathComponents == application.pathComponents ? applicationDepth : nil } ?? -1
        return isTool(url.pathComponents, applicationDepth: applicationDepth, bundleDepth: bundleDepth)
    }

    static func identity(path: String, signing: CodeSigning) -> AppIdentity {
        let place = BundlePlace(path: path)
        let executable = place.url.lastPathComponent
        guard let applicationURL = place.application, let application = Bundle(url: applicationURL) else {
            let bundle = place.innermostBundle.flatMap(Bundle.init(url:))
            let identifier = bundle?.bundleIdentifier
            let name = bundle.flatMap(displayName) ?? VersionedPath.programName(path) ?? executable
            return AppIdentity(name: name, tileHex: tileHex(for: identifier ?? path), bundleID: identifier, path: path, signing: signing)
        }
        if place.isTool {
            let identifier = signing.isVerified ? signing.identifier : nil
            return AppIdentity(name: executable, tileHex: tileHex(for: identifier ?? path), bundleID: identifier, path: path, signing: signing,
                               containerBundleID: application.bundleIdentifier)
        }
        var helper: (name: String, identifier: String?)?
        if let bundleDepth = place.bundleDepth, bundleDepth != place.applicationDepth, let innermost = place.innermostBundle,
           let bundle = Bundle(url: innermost) {
            helper = (displayName(bundle) ?? (place.components[bundleDepth - 1] as NSString).deletingPathExtension, bundle.bundleIdentifier)
        } else if place.url.deletingLastPathComponent().lastPathComponent != "MacOS"
                    || executable != (application.executableURL?.lastPathComponent ?? executable) {
            helper = (executable, nil)
        }
        let name = displayName(application) ?? applicationURL.deletingPathExtension().lastPathComponent
        let identifier = application.bundleIdentifier
        return AppIdentity(name: name, tileHex: tileHex(for: identifier ?? applicationURL.path), bundleID: identifier, path: path,
                           helperName: helper?.name, helperBundleID: helper?.identifier, signing: signing)
    }

    static func owner(of path: String) -> (bundleID: String, isMain: Bool)? {
        let place = BundlePlace(path: path)
        guard !place.isTool, let applicationURL = place.application, let application = Bundle(url: applicationURL),
              let identifier = application.bundleIdentifier else { return nil }
        let main = applicationURL.appendingPathComponent("Contents/MacOS/\(application.executableURL?.lastPathComponent ?? "")")
        return (identifier, place.url.path == main.path)
    }

    private static func displayName(_ bundle: Bundle) -> String? {
        let localized = bundle.localizedInfoDictionary ?? [:], plain = bundle.infoDictionary ?? [:]
        return ["CFBundleDisplayName", "CFBundleName"].lazy.compactMap { (localized[$0] ?? plain[$0]) as? String }.first { !$0.isEmpty }
    }

    static func tileHex(for key: String) -> String {
        var key = key
        let color = key.withUTF8 { engf_tile_color($0.baseAddress, $0.count) }
        return String(format: "#%06X", color)
    }
}
