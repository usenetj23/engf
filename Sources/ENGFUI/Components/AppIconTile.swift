import SwiftUI
import AppKit
import ENGFCore

public struct AppIconTile: View {
    private let name: String
    private let letter: String
    private let tileHex: String
    private let bundleID: String?
    private let path: String?
    private let size: CGFloat

    public init(app: AppIdentity, size: CGFloat = 20) {
        self.init(name: app.name, letter: app.letter, tileHex: app.tileHex, bundleID: app.bundleID, path: app.path, size: size)
    }

    public init(ref: AppRef, size: CGFloat = 20) {
        self.init(name: ref.name, letter: ref.letter, tileHex: ref.tileHex, bundleID: ref.bundleID, path: ref.path, size: size)
    }

    public init(name: String, letter: String, tileHex: String = "#8E8E93", bundleID: String? = nil, path: String? = nil, size: CGFloat = 20) {
        (self.name, self.letter, self.tileHex) = (name, letter, tileHex)
        (self.bundleID, self.path, self.size) = (bundleID, path, size)
    }

    public var body: some View {
        icon
            .frame(width: size, height: size)
            .accessibilityElement()
            .accessibilityLabel(name)
    }

    @ViewBuilder private var icon: some View {
        if let image = AppIconCache.icon(bundleID: bundleID, path: path) {
            Image(nsImage: image).resizable().interpolation(.high)
        } else {
            let tile = RoundedRectangle(cornerRadius: Theme.Radius.tile * size, style: .continuous)
            tile.fill(Theme.tileColor(tileHex)).overlay {
                Text(letter).font(.system(size: 0.55 * size, weight: .semibold)).foregroundStyle(.white)
            }
        }
    }
}

enum AppIconCache {
    private static var lookedUp: [String: NSImage?] = [:]

    static func icon(bundleID: String?, path: String?) -> NSImage? {
        let key = bundleID ?? path ?? ""
        if key.isEmpty { return nil }
        if let known = lookedUp[key] { return known }
        let found = bundleLocation(bundleID: bundleID, path: path).map { NSWorkspace.shared.icon(forFile: $0) }
        lookedUp[key] = .some(found)
        return found
    }

    private static func bundleLocation(bundleID: String?, path: String?) -> String? {
        if let bundleID, let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) { return url.path }
        guard let path, let bundle = enclosingBundle(of: path), FileManager.default.fileExists(atPath: bundle) else { return nil }
        return bundle
    }

    nonisolated static func enclosingBundle(of path: String) -> String? {
        path.range(of: ".app").map { String(path[..<$0.upperBound]) }
    }
}
