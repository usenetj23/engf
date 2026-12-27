import Foundation
import Testing
@testable import ENGFCore

@Suite("GeoIP") struct GeoIPTests {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    static let countryDB = root.appendingPathComponent("Resources/GeoIP/dbip-country-lite.mmdb")
    static let networkDB = root.appendingPathComponent("Resources/GeoIP/dbip-asn-lite.mmdb")
    static let worldMap = (try? WorldMap(url: root.appendingPathComponent("Resources/Map/ne_110m_admin_0_countries.geojson"))) ?? .empty
    static let cityArchive = ProcessInfo.processInfo.environment["ENGF_CITY_DB_GZ"].map(URL.init(fileURLWithPath:))

    static func temporaryFolder() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("engf-geoip-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    static func gzip(_ file: URL, into folder: URL) throws -> URL {
        let copy = folder.appendingPathComponent(file.lastPathComponent)
        try FileManager.default.copyItem(at: file, to: copy)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/gzip")
        process.arguments = ["-N", copy.path]
        try process.run()
        process.waitUntilExit()
        return copy.appendingPathExtension("gz")
    }


    @Test func gunzipRestoresTheOriginalBytes() throws {
        let dir = try Self.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let archive = try Self.gzip(Self.countryDB, into: dir)
        let out = dir.appendingPathComponent("out.mmdb")
        let written = try Gunzip.decompress(archive, to: out, chunkSize: 64 * 1024)
        let original = try Data(contentsOf: Self.countryDB)
        #expect(written == UInt64(original.count))
        #expect(try Data(contentsOf: out) == original)
    }

    @Test func gunzipRejectsOtherFiles() throws {
        let dir = try Self.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(throws: Gunzip.Failure.notGzip) { try Gunzip.decompress(Self.countryDB, to: dir.appendingPathComponent("x")) }
    }

    @Test func gunzipRejectsATruncatedArchive() throws {
        let dir = try Self.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let archive = try Self.gzip(Self.countryDB, into: dir)
        let data = try Data(contentsOf: archive)
        try data.prefix(data.count / 2).write(to: archive)
        #expect(throws: (any Error).self) { try Gunzip.decompress(archive, to: dir.appendingPathComponent("x")) }
    }

    @Test func gzipHeaderFields() throws {
        let plain: [UInt8] = [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3]
        #expect(try Gunzip.headerLength(Data(plain)) == 10)
        let named = [0x1F, 0x8B, 8, 0x08, 0, 0, 0, 0, 0, 3] + Array("a.mmdb".utf8) + [0]
        #expect(try Gunzip.headerLength(Data(named)) == 17)
        let extra: [UInt8] = [0x1F, 0x8B, 8, 0x04, 0, 0, 0, 0, 0, 3, 0x2C, 0x01] + Array(repeating: 0, count: 300)
        #expect(try Gunzip.headerLength(Data(extra)) == 312)
    }


    @Test func releaseMonthsAreUTC() {
        let date = Date(timeIntervalSince1970: 1_796_085_000)
        #expect(CityDatabase.month(of: date) == "2026-12")
        #expect(CityDatabase.candidateMonths(now: date) == ["2026-12", "2026-11"])
        #expect(CityDatabase.url(month: "2026-12").absoluteString == "https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz")
        let january = Date(timeIntervalSince1970: 1_799_000_000)
        #expect(CityDatabase.candidateMonths(now: january) == ["2027-01", "2026-12"])
    }

    @Test func updateIsDueOnlyInALaterMonth() {
        let build = Date(timeIntervalSince1970: 1_793_000_000)
        #expect(!CityDatabase.isUpdateDue(installedBuild: build, now: build.addingTimeInterval(3 * 86_400)))
        #expect(CityDatabase.isUpdateDue(installedBuild: build, now: build.addingTimeInterval(7 * 86_400)))
    }

    @Test func installRefusesACountryDatabase() throws {
        let dir = try Self.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let archive = try Self.gzip(Self.countryDB, into: dir)
        let folder = dir.appendingPathComponent("GeoIP")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        #expect(throws: CityDatabase.Failure.notCityLevel("DBIP-Country-Lite")) { try CityDatabase.install(archive: archive, into: folder) }
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)
    }

    @Test func installRefusesAnArchiveThatUnpacksBeyondTheLimit() throws {
        let dir = try Self.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let archive = try Self.gzip(Self.countryDB, into: dir)
        let folder = dir.appendingPathComponent("GeoIP")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        #expect(throws: Gunzip.Failure.tooLarge) { try CityDatabase.install(archive: archive, into: folder, limit: 64 * 1024) }
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).isEmpty)
    }


    @Test func countryDatabasePlacesAddressesOnTheCountryLabelPoint() throws {
        let geo = try MMDBGeoIP(databaseURL: Self.countryDB, worldMap: Self.worldMap)
        #expect(!geo.isCityLevel)
        let g = try #require(geo.lookup(ip: "1.1.1.1"))
        #expect(!g.hasCity)
        let label = try #require(Self.worldMap.country(code: g.countryCode)?.labelPoint)
        #expect(g.latitude == label.latitude && g.longitude == label.longitude)
        #expect(geo.lookup(ip: "192.168.1.4") == .local)
        #expect(geo.lookup(ip: "::") == nil)
        #expect(geo.lookup(ip: "0.0.0.0") == nil)
    }

    @Test func libraryFallsBackToTheBundledDatabase() throws {
        let dir = try Self.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let library = GeoIPLibrary(userFolder: dir.appendingPathComponent("GeoIP"), bundledFiles: [Self.countryDB], worldMap: Self.worldMap)
        let info = try #require(library.info)
        #expect(!info.isCityLevel && !info.isDownloaded)
        #expect(library.lookup(ip: "8.8.8.8")?.countryCode == "US")
        #expect(try library.removeDownloaded()?.url == Self.countryDB)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_NETWORK_TESTS"] == "1", "Set ENGF_NETWORK_TESTS=1 to download from DB-IP"))
    func downloadsTheNewestRelease() async throws {
        let dir = try Self.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let progress = ProgressLog()
        let installed = try await CityDatabase.download(into: dir) { progress.add($0) }
        #expect(CityDatabase.candidateMonths(now: Date()).contains(installed.month))
        let reader = try MMDBReader(url: installed.url)
        #expect(reader.metadata.databaseType.localizedCaseInsensitiveContains("city"))
        #expect(CityDatabase.candidateMonths(now: Date()).contains(CityDatabase.month(of: reader.metadata.buildEpoch)))
        let seen = progress.values
        #expect(!seen.isEmpty, "no progress")
        #expect(seen == seen.sorted(), "\(seen)")
        #expect(seen.count <= 101)
    }

    final class ProgressLog: @unchecked Sendable {
        private let lock = NSLock()
        private var log: [Double] = []
        func add(_ v: Double) { lock.withLock { log.append(v) } }
        var values: [Double] { lock.withLock { log } }
    }

    @Test(.enabled(if: cityArchive != nil, "Set ENGF_CITY_DB_GZ to a DB-IP City Lite .mmdb.gz"))
    func cityDatabaseInstallsAndWinsOverTheBundledOne() throws {
        let archive = try #require(Self.cityArchive)
        let dir = try Self.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let folder = dir.appendingPathComponent("GeoIP")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let library = GeoIPLibrary(userFolder: folder, bundledFiles: [Self.countryDB], worldMap: Self.worldMap)
        #expect(library.info?.isCityLevel == false)

        let installed = try CityDatabase.install(archive: archive, into: folder)
        #expect(installed.lastPathComponent == CityDatabase.fileName)
        let info = try #require(library.reload())
        #expect(info.isCityLevel && info.isDownloaded)

        let g = try #require(library.lookup(ip: "8.8.8.8"))
        #expect(g.countryCode == "US" && g.hasCity && g.region?.isEmpty == false)
        let label = try #require(Self.worldMap.country(code: "US")?.labelPoint)
        #expect(g.latitude != label.latitude || g.longitude != label.longitude)
        #expect(g.id == "US/\(g.region ?? "")/\(g.city)")

        _ = try CityDatabase.install(archive: archive, into: folder)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path) == [CityDatabase.fileName])

        #expect(try library.removeDownloaded()?.isCityLevel == false)
        #expect(library.lookup(ip: "8.8.8.8")?.hasCity == false)
    }
}

@Suite("Damaged country databases") struct MMDBDamageTests {
    private static let marker = Data([0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8))

    private static func key(_ text: String) -> Data { Data([2 << 5 | UInt8(text.utf8.count)]) + Data(text.utf8) }

    private static func number(_ value: Double) -> Data {
        Data([3 << 5 | 8]) + withUnsafeBytes(of: value.bitPattern.bigEndian) { Data($0) }
    }

    private static func metadata(nodes: Double, size: Double = 24) -> Data {
        marker + Data([7 << 5 | 3]) + key("node_count") + number(nodes) + key("record_size") + number(size) + key("ip_version") + number(4)
    }

    @Test(arguments: [Double.infinity, .nan, 1e300, -1, 0.5, 9e18])
    func aNodeCountNoFileCanHaveIsRefused(nodes: Double) {
        #expect(throws: MMDBError.self) { try MMDBReader(data: Data(count: 64) + Self.metadata(nodes: nodes)) }
        #expect(throws: MMDBError.self) { try MMDBReader(data: Data(count: 64) + Self.metadata(nodes: 1, size: nodes)) }
    }

    @Test func listsInsideListsEndTheLookup() throws {
        var section = Data()
        for level in 1...12 {
            section += Data([28, 4])
            for _ in 0..<28 { let next = level * 58; section += Data([1 << 5 | UInt8(next >> 8), UInt8(next & 0xff)]) }
        }
        section += Data([2 << 5])
        let reader = try MMDBReader(data: Data([0, 0, 17, 0, 0, 17]) + Data(count: 16) + section + Self.metadata(nodes: 1))
        #expect(reader.place("192.0.2.1") == nil)
    }
}

@Suite("Interface names") struct InterfaceNameTests {
    @Test func anUnknownInterfaceReadsAsUnknown() {
        #expect(NetworkInterface(name: "unknown", kind: .other).displayName == "Unknown")
        #expect(NetworkInterface(name: "", kind: .other).displayName == "Unknown")
        #expect(NetworkInterface(name: "bridge0", kind: .other).displayName == "bridge0")
    }
}
