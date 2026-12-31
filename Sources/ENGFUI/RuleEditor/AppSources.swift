import AppKit
import ENGFCore
import UniformTypeIdentifiers

enum AppCatalog {
    nonisolated static let resolver = AppIdentityResolver()

    static func running() -> [AppCandidate] {
        let ownID = Bundle.main.bundleIdentifier
        return NSWorkspace.shared.runningApplications.compactMap { app in
            guard app.activationPolicy == .regular, app.bundleIdentifier != ownID, let name = app.localizedName else { return nil }
            let executable = app.executableURL?.path
            return AppCandidate(name: name, bundleID: app.bundleIdentifier, path: executable, source: .running)
        }
    }

    nonisolated static func installed() -> [AppCandidate] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let folders = ["/Applications", "/System/Applications"].flatMap { [$0, $0 + "/Utilities"] } + [home + "/Applications"]
        var listed = Set<String>()
        return folders.flatMap(bundles(in:))
            .compactMap { candidate(forBundleAt: $0, source: .installed) }
            .filter { listed.insert($0.id).inserted }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    nonisolated private static func bundles(in folder: String) -> [URL] {
        let base = URL(fileURLWithPath: folder)
        let names = (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []
        return names.filter { $0.hasSuffix(".app") }.map { base.appendingPathComponent($0) }
    }

    nonisolated static func candidate(forFileAt url: URL, source: AppCandidate.Source = .chosen) -> AppCandidate? {
        guard url.pathExtension != "app" else { return candidate(forBundleAt: url, source: source) }
        let isTool = FileManager.default.isExecutableFile(atPath: url.path)
        return isTool ? AppCandidate(name: url.lastPathComponent, bundleID: nil, path: url.path, source: source) : nil
    }

    nonisolated static func candidate(forBundleAt url: URL, source: AppCandidate.Source) -> AppCandidate? {
        guard let bundle = Bundle(url: url) else { return nil }
        let info = bundle.infoDictionary ?? [:]
        let shown = ["CFBundleDisplayName", "CFBundleName"].lazy.compactMap { info[$0] as? String }.first
        return AppCandidate(name: shown ?? url.deletingPathExtension().lastPathComponent, bundleID: bundle.bundleIdentifier,
                            path: bundle.executableURL?.path, source: source)
    }

    static func chooseFile(_ use: @escaping (AppCandidate) -> Void) {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowedContentTypes = [.application, .unixExecutable]
        panel.title = tr("Choose an Application")
        panel.message = tr("Choose an application or a command-line tool.")
        panel.prompt = tr("Choose")
        guard panel.runVisibly() == .OK, let file = panel.url else { return }
        Task { if let found = await chosen(file) { use(found) } }
    }

    @concurrent private static func chosen(_ file: URL) async -> AppCandidate? {
        let found = candidate(forFileAt: file)
        if let path = found?.path { _ = resolver.identity(executablePath: path) }
        return found
    }
}
