import AppKit
import ENGFCore

enum AppDisplayName {
    private static var cache: [String: String] = [:]
    private static let lock = NSLock()

    static func resolve(_ matcher: AppMatcher, appGroups: [AppGroup]) -> String {
        switch matcher {
        case .any: tr("Any app")
        case .appleServices: tr("Apple Services")
        case .developer(let d): tr("\(d.name) (developer)")
        case .group(let id): appGroups.first(where: { $0.id == id }).map { tr("\($0.name) (group)") } ?? tr("Missing app group")
        case .tag(let tag): tr("Tag \(tag)")
        case .app(let ref): resolve(ref)
        }
    }

    static func resolve(_ ref: AppRef) -> String {
        let key: String
        if let bundleID = ref.bundleID, !bundleID.isEmpty { key = "bundle:\(bundleID)|\(ref.path ?? "")" }
        else if let path = ref.path, !path.isEmpty { key = "path:\(path)" }
        else { key = "name:\(ref.name)" }
        lock.lock()
        let cached = cache[key]
        lock.unlock()
        if let cached { return cached }
        let resolved = lookup(ref)
        lock.lock()
        cache[key] = resolved
        lock.unlock()
        return resolved
    }

    private static func lookup(_ ref: AppRef) -> String {
        if let name = ref.path.flatMap(VersionedPath.programName) { return name }
        if let path = ref.path, let host = enclosingBundle(around: URL(fileURLWithPath: path)),
           FileManager.default.fileExists(atPath: path), AppIdentityResolver.owningApplication(executablePath: path) == nil,
           let hostName = displayName(at: host) {
            return "\(ref.name) (\(hostName))"
        }
        if let bundleID = ref.bundleID, !bundleID.isEmpty {
            if let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first?.localizedName,
               !running.isEmpty {
                return running
            }
            if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID),
               let name = displayName(at: url), !name.isEmpty {
                return name
            }
        }
        if let path = ref.path, !path.isEmpty {
            for candidate in [path, path.hasPrefix("/") ? path : "/" + path] {
                let url = URL(fileURLWithPath: candidate)
                guard FileManager.default.fileExists(atPath: url.path) else { continue }
                if let name = displayName(at: enclosingBundle(around: url) ?? url), !name.isEmpty { return name }
            }
        }
        return ref.name
    }

    private static func enclosingBundle(around url: URL) -> URL? {
        var candidate = url.deletingLastPathComponent()
        for _ in 0..<8 {
            if candidate.pathExtension == "app" { return candidate }
            let parent = candidate.deletingLastPathComponent()
            if parent.path == candidate.path { break }
            candidate = parent
        }
        return nil
    }

    private static func displayName(at url: URL) -> String? {
        guard let bundle = Bundle(url: url) else { return nil }
        let info = bundle.localizedInfoDictionary ?? bundle.infoDictionary
        return (info?["CFBundleDisplayName"] as? String) ?? (info?["CFBundleName"] as? String)
    }
}