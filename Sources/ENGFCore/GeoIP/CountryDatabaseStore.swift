import Foundation

public final class CountryDatabaseStore: @unchecked Sendable {
    public static let fileName = "country.mmdb"
    public static let maximumBytes = 64 * 1024 * 1024

    private let lock = NSLock()
    private let installedURL: URL?
    private var reader: MMDBReader?

    public static func shouldSend(appBuild: Date?, filterEpoch: Double) -> Bool {
        guard let appBuild else { return false }
        return abs(appBuild.timeIntervalSince1970 - filterEpoch) >= 1
    }

    public init(directory: URL?) {
        installedURL = directory?.appendingPathComponent(Self.fileName)
        reader = installedURL.flatMap { try? MMDBReader(url: $0) }
    }

    public init(contentsOf url: URL?) {
        installedURL = nil
        reader = url.flatMap { try? MMDBReader(url: $0) }
    }

    public var buildDate: Date? { lock.withLock { reader?.metadata.buildEpoch } }

    public func load(contentsOf url: URL?) {
        let next = url.flatMap { try? MMDBReader(url: $0) }
        lock.withLock { reader = next }
    }

    @discardableResult
    public func install(_ data: Data) -> Bool {
        guard let installedURL, !data.isEmpty, data.count <= Self.maximumBytes,
              let next = try? MMDBReader(data: data),
              ["country", "city"].contains(where: { next.metadata.databaseType.localizedCaseInsensitiveContains($0) })
        else { return false }
        do {
            try data.write(to: installedURL, options: [.atomic])
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: installedURL.path)
        } catch {
            return false
        }
        lock.withLock { reader = next }
        return true
    }

    public func countryCode(ip: String) -> String? {
        guard let address = IPAddress(ip), !MMDBGeoIP.isNonRoutable(address),
              let reader = lock.withLock({ reader }), let record = reader.lookup(ip) else { return nil }
        return (record["country"] ?? record["registered_country"])?["iso_code"]?.stringValue
    }
}
