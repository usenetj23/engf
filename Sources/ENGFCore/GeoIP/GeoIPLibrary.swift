import Foundation
import Synchronization

public final class GeoIPLibrary: GeoIPResolving, Sendable {
    public struct Info: Sendable, Equatable {
        public var databaseType: String
        public var buildDate: Date
        public var isCityLevel: Bool
        public var url: URL
        public var isDownloaded: Bool
    }

    private struct Opened {
        var geo: MMDBGeoIP
        var info: Info
        var namesOwners: Bool { info.databaseType.localizedCaseInsensitiveContains("asn") }
    }

    private struct Choice {
        var answering: Opened?
        var country: URL?
        var owners: URL?
    }

    public let userFolder: URL
    private let bundledFiles: [URL]
    private let worldMap: WorldMap
    private let choice = Mutex(Choice())

    public init(userFolder: URL, bundledFiles: [URL], worldMap: WorldMap) {
        self.userFolder = userFolder
        self.bundledFiles = bundledFiles
        self.worldMap = worldMap
        PrivateFile.removeLeftovers()
        reload()
    }

    public var info: Info? { choice.withLock { $0.answering?.info } }
    public var countryDatabaseURL: URL? { choice.withLock { $0.country } }
    public var ownerDatabaseURL: URL? { choice.withLock { $0.owners } }
    public var downloadedFileURL: URL { userFolder.appendingPathComponent(CityDatabase.fileName) }

    public func lookup(ip: String) -> GeoLocation? {
        choice.withLock { $0.answering?.geo }?.lookup(ip: ip)
    }

    @discardableResult
    public func reload() -> Info? {
        let opened = candidateFiles().compactMap(open)
        let places = opened.filter { !$0.namesOwners }
        let next = Choice(answering: Self.newest(places.filter(\.info.isCityLevel)) ?? places.first,
                          country: Self.newest(places.filter { !$0.info.isCityLevel })?.info.url,
                          owners: Self.newest(opened.filter(\.namesOwners))?.info.url)
        choice.withLock { $0 = next }
        return next.answering?.info
    }

    @discardableResult
    public func removeDownloaded() throws -> Info? {
        let file = downloadedFileURL
        if FileManager.default.fileExists(atPath: file.path) { try FileManager.default.removeItem(at: file) }
        return reload()
    }

    private func candidateFiles() -> [URL] {
        let listed = (try? FileManager.default.contentsOfDirectory(at: userFolder, includingPropertiesForKeys: nil)) ?? []
        let own = listed.filter { $0.pathExtension.caseInsensitiveCompare("mmdb") == .orderedSame }
        return own.sorted { $0.lastPathComponent < $1.lastPathComponent } + bundledFiles
    }

    private func open(_ url: URL) -> Opened? {
        guard let geo = try? MMDBGeoIP(databaseURL: url, worldMap: worldMap) else { return nil }
        let metadata = geo.reader.metadata
        let isDownloaded = url.standardizedFileURL == downloadedFileURL.standardizedFileURL
        return Opened(geo: geo, info: Info(databaseType: metadata.databaseType, buildDate: metadata.buildEpoch,
                                           isCityLevel: geo.isCityLevel, url: url, isDownloaded: isDownloaded))
    }

    private static func newest(_ candidates: [Opened]) -> Opened? {
        candidates.max { $0.info.buildDate < $1.info.buildDate }
    }
}
