import Foundation

public final class InternetAccessPolicyCache: @unchecked Sendable {
    public static let shared = InternetAccessPolicyCache()
    public static let limit = 64

    private struct Entry { var stamp: Date?; var set: InternetAccessPolicySet }
    private let lock = NSLock()
    private var entries: [String: Entry] = [:]
    private let loader: @Sendable (URL) -> InternetAccessPolicySet

    public init(loader: @escaping @Sendable (URL) -> InternetAccessPolicySet = InternetAccessPolicyLoader.loadSet) {
        self.loader = loader
    }

    static func stamp(of bundle: URL) -> Date? {
        ["Contents/_CodeSignature/CodeResources", "Contents/Info.plist"].lazy
            .compactMap { try? bundle.appendingPathComponent($0).resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate }
            .first
    }

    public func policies(bundle: URL) -> InternetAccessPolicySet {
        let stamp = Self.stamp(of: bundle)
        lock.lock()
        if let hit = entries[bundle.path], hit.stamp == stamp { lock.unlock(); return hit.set }
        lock.unlock()
        let set = loader(bundle)
        lock.lock()
        if entries.count >= Self.limit { entries.removeAll() }
        entries[bundle.path] = Entry(stamp: stamp, set: set)
        lock.unlock()
        return set
    }
}
