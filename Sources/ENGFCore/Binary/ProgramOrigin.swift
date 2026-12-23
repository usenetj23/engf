import Foundation

public struct ProgramOrigin: Sendable, Hashable {
    public var notarization: Notarization
    public var download: DownloadOrigin?
    public var package: PackageOrigin?

    public init(notarization: Notarization, download: DownloadOrigin? = nil, package: PackageOrigin? = nil) {
        (self.notarization, self.download, self.package) = (notarization, download, package)
    }

    public static func read(_ app: AppIdentity, isRunning: Bool) -> ProgramOrigin? { checked(app, isRunning: isRunning).origin }

    static func checked(_ app: AppIdentity, isRunning: Bool) -> (origin: ProgramOrigin?, isCurrent: Bool) {
        guard app.path.hasPrefix("/") else { return (nil, true) }
        let check = Notarization.check(path: app.path, signing: app.signing, validatesExecutable: !isRunning)
        let origin = ProgramOrigin(notarization: check.notarization, download: DownloadOrigin.read(path: outermostBundle(of: app.path) ?? app.path),
                                   package: PackageOrigin.read(path: app.path))
        return (origin, check.matchesSigning)
    }

    public static func cached(_ app: AppIdentity, isRunning: Bool, forAlert: Bool = false) async -> ProgramOrigin? {
        let queue = isRunning ? nil : forAlert ? alertChecks : wholeChecks
        return await reads.origin(cacheKey(app, isRunning: isRunning), onQueue: queue) { checked(app, isRunning: isRunning) }
    }

    private static let wholeChecks = DispatchQueue(label: "ProgramOrigin.wholeChecks", qos: .utility)
    private static let alertChecks = DispatchQueue(label: "ProgramOrigin.alertChecks", qos: .userInitiated)

    static func cacheKey(_ app: AppIdentity, isRunning: Bool) -> String {
        let code = app.signing.cdhash ?? fileIdentity(app.path)
        return "\(app.path)|\(code)|\(isRunning)"
    }

    static func fileIdentity(_ path: String) -> String {
        var info = stat()
        guard stat(path, &info) == 0 else { return "" }
        return "\(info.st_dev):\(info.st_ino):\(info.st_mtimespec.tv_sec).\(info.st_mtimespec.tv_nsec):\(info.st_size)"
    }

    static let maximumCached = 512
    private static let reads = Reads()

    private actor Reads {
        private var entries: [String: Task<(origin: ProgramOrigin?, isCurrent: Bool), Never>] = [:]

        func origin(_ key: String, onQueue queue: DispatchQueue?,
                    read: @escaping @Sendable () -> (origin: ProgramOrigin?, isCurrent: Bool)) async -> ProgramOrigin? {
            if let reading = entries[key] { return await reading.value.origin }
            if entries.count >= ProgramOrigin.maximumCached { entries.removeAll() }
            let reading = Task.detached(priority: .utility) {
                guard let queue else { return read() }
                return await withCheckedContinuation { done in queue.async { done.resume(returning: read()) } }
            }
            entries[key] = reading
            let result = await reading.value
            if !result.isCurrent, entries[key] == reading { entries[key] = nil }
            return result.origin
        }
    }

    static func outermostBundle(of path: String) -> String? {
        path.range(of: ".app/").map { String(path[..<$0.lowerBound]) + ".app" }
    }
}
