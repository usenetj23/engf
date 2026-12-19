import Foundation

nonisolated struct BundledResources: Sendable {
    let roots: [URL]

    static let app = BundledResources(roots: appRoots())

    private static func appRoots() -> [URL] {
        let above = sequence(first: Bundle.main.bundleURL) { $0.deletingLastPathComponent() }.dropFirst().prefix(6)
        let checkouts = above.map { $0.appending(path: "Resources", directoryHint: .isDirectory) }
            .filter { FileManager.default.fileExists(atPath: $0.appending(path: "Map").path) }
        return Array(Bundle.main.resourceURL.map { [$0] } ?? []) + checkouts
    }

    func files(_ type: String, in folder: String) -> [URL] {
        roots.flatMap { root in
            [root.appending(path: folder, directoryHint: .isDirectory), root]
                .flatMap { (try? FileManager.default.contentsOfDirectory(at: $0, includingPropertiesForKeys: nil)) ?? [] }
                .filter { $0.pathExtension.lowercased() == type }
                .sorted { $0.lastPathComponent < $1.lastPathComponent }
        }
    }

    func file(_ name: String, in folder: String) -> URL? {
        files((name as NSString).pathExtension, in: folder).first { $0.lastPathComponent == name }
    }

    static func firstRead<Value>(_ urls: [URL], _ read: (URL) throws -> Value?) -> Value? {
        for url in urls { if let value = (try? read(url)) ?? nil { return value } }
        return nil
    }
}
