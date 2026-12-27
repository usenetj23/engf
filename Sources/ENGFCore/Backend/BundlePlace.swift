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
        if bundleDepth == applicationDepth, inside.first == "Contents", let folder = inside.dropFirst().first, toolFolders.contains(folder) { return true }
        guard let name = inside.last, inside.first != "Wrapper", isGeneralTool(name) else { return false }
        guard inside.count == 1 || (inside.count == 3 && inside.starts(with: ["Contents", "MacOS"])) else { return true }
        let application = URL(fileURLWithPath: NSString.path(withComponents: Array(components.prefix(applicationDepth))), isDirectory: true)
        guard let main = BundleFacts(application)?.executable else { return false }
        return main != name
    }

    static func isGeneralTool(_ name: String) -> Bool {
        var name = name
        return name.withUTF8 { engf_is_general_tool($0.baseAddress, $0.count) }
    }

    static func isTool(_ url: URL, in application: URL, innermostBundle: URL?) -> Bool {
        let applicationDepth = application.pathComponents.count
        let bundleDepth = innermostBundle.flatMap { $0.pathComponents == application.pathComponents ? applicationDepth : nil } ?? -1
        return isTool(url.pathComponents, applicationDepth: applicationDepth, bundleDepth: bundleDepth)
    }

    static func identity(path: String, signing: CodeSigning) -> AppIdentity {
        let place = BundlePlace(path: path)
        let executable = place.url.lastPathComponent
        let shownExecutable = safeName(executable)
        guard let applicationURL = place.application, let application = BundleFacts(applicationURL) else {
            let bundle = place.innermostBundle.flatMap(BundleFacts.init)
            let identifier = bundle?.identifier
            let name = bundle?.displayName ?? VersionedPath.programName(path).map(safeName) ?? shownExecutable
            return AppIdentity(name: name, tileHex: tileHex(for: identifier ?? path), bundleID: identifier, path: path, signing: signing)
        }
        if place.isTool {
            let identifier = signing.isVerified ? signing.identifier : nil
            return AppIdentity(name: shownExecutable, tileHex: tileHex(for: identifier ?? path), bundleID: identifier, path: path, signing: signing,
                               containerBundleID: application.identifier)
        }
        var helper: (name: String, identifier: String?)?
        if let bundleDepth = place.bundleDepth, bundleDepth != place.applicationDepth, let innermost = place.innermostBundle,
           let bundle = BundleFacts(innermost) {
            helper = (bundle.displayName ?? safeName((place.components[bundleDepth - 1] as NSString).deletingPathExtension), bundle.identifier)
        } else if place.url.deletingLastPathComponent().lastPathComponent != "MacOS"
                    || executable != (application.executable ?? executable) {
            helper = (shownExecutable, nil)
        }
        let name = application.displayName ?? safeName(applicationURL.deletingPathExtension().lastPathComponent)
        let identifier = application.identifier
        return AppIdentity(name: name, tileHex: tileHex(for: identifier ?? applicationURL.path), bundleID: identifier, path: path,
                           helperName: helper?.name, helperBundleID: helper?.identifier, signing: signing)
    }

    static let longestName = 256

    static func visibleName(_ raw: String) -> String? {
        let clean = String(String.UnicodeScalarView(raw.unicodeScalars
            .filter { ![.control, .format, .lineSeparator, .paragraphSeparator].contains($0.properties.generalCategory) }
            .prefix(longestName))).trimmingCharacters(in: .whitespaces)
        return clean.isEmpty ? nil : clean
    }

    static func safeName(_ raw: String) -> String { visibleName(raw) ?? "?" }

    static func owner(of path: String) -> (bundleID: String, isMain: Bool)? {
        let place = BundlePlace(path: path)
        guard !place.isTool, let applicationURL = place.application, let application = BundleFacts(applicationURL),
              let identifier = application.identifier else { return nil }
        let main = applicationURL.appendingPathComponent("Contents/MacOS/\(application.executable ?? "")")
        return (identifier, place.url.path == main.path)
    }

    static func tileHex(for key: String) -> String {
        var key = key
        let color = key.withUTF8 { engf_tile_color($0.baseAddress, $0.count) }
        return String(format: "#%06X", color)
    }
}

private struct BundleFacts {
    let identifier: String?
    let displayName: String?
    let executable: String?

    init?(_ url: URL) {
        guard let bundle = Bundle(url: url) else { return nil }
        let kept = bundle.infoDictionary ?? [:]
        let now = Self.infoOnDisk(url) ?? kept
        let isSame = ["CFBundleIdentifier", "CFBundleDisplayName", "CFBundleName", "CFBundleExecutable"].allSatisfy {
            kept[$0] as? String == now[$0] as? String
        }
        let localized = isSame ? bundle.localizedInfoDictionary ?? [:] : [:]
        identifier = isSame ? bundle.bundleIdentifier : now["CFBundleIdentifier"] as? String
        displayName = ["CFBundleDisplayName", "CFBundleName"].lazy
            .compactMap { ((localized[$0] ?? now[$0]) as? String).flatMap(BundlePlace.visibleName) }.first
        executable = isSame ? bundle.executableURL?.lastPathComponent : now["CFBundleExecutable"] as? String ?? url.deletingPathExtension().lastPathComponent
    }

    private static let largestInfo: off_t = 1 << 20

    private static func infoOnDisk(_ url: URL) -> [String: Any]? {
        let sizes = ["Contents/Info-macos.plist", "Contents/Info.plist", "Info-macos.plist", "Info.plist"].compactMap { name in
            var file = stat()
            return stat(url.appendingPathComponent(name).path, &file) == 0 ? file.st_size : nil
        }
        guard !sizes.isEmpty, sizes.allSatisfy({ $0 <= largestInfo }),
              let info = CFBundleCopyInfoDictionaryInDirectory(url as CFURL) as? [String: Any], !info.isEmpty else { return nil }
        return info
    }
}
