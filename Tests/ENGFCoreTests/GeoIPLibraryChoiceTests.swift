import Foundation
import Testing
@testable import ENGFCore

@Suite("GeoIP library choice") struct GeoIPLibraryChoiceTests {
    static let place = MMDBFixture.Value.map([("country", .map([("iso_code", .string("PL"))]))])

    static func write(_ folder: URL, _ name: String, type: String, epoch: UInt32) throws {
        try MMDBFixture.database(type: type, record: place, buildEpoch: epoch).write(to: folder.appendingPathComponent(name))
    }

    @Test func takesTheNewestOfEachKind() throws {
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Self.write(dir, "a.mmdb", type: "DBIP-City-Lite", epoch: 2_100_000_000)
        try Self.write(dir, "b.MMDB", type: "DBIP-City-Lite", epoch: 2_100_000_000)
        try Self.write(dir, "c.mmdb", type: "DBIP-City-Lite", epoch: 2_000_000_000)
        try Self.write(dir, "d.mmdb", type: "DBIP-Country-Lite", epoch: 2_200_000_000)
        try Self.write(dir, "e.mmdb", type: "DBIP-ASN-Lite", epoch: 2_300_000_000)
        try Self.write(dir, "f.mmdb", type: "DBIP-ASN-Lite", epoch: 1)
        try Self.write(dir, "g.txt", type: "DBIP-City-Lite", epoch: 2_400_000_000)
        try Data("broken".utf8).write(to: dir.appendingPathComponent("h.mmdb"))
        let library = GeoIPLibrary(userFolder: dir, bundledFiles: [GeoIPTests.countryDB], worldMap: GeoIPTests.worldMap)
        let info = try #require(library.info)
        #expect(info.url.lastPathComponent == "a.mmdb" && info.isCityLevel && !info.isDownloaded)
        #expect(info.databaseType == "DBIP-City-Lite" && info.buildDate == Date(timeIntervalSince1970: 2_100_000_000))
        #expect(library.countryDatabaseURL?.lastPathComponent == "d.mmdb")
        #expect(library.ownerDatabaseURL?.lastPathComponent == "e.mmdb")
        #expect(library.lookup(ip: "8.8.8.8")?.countryCode == "PL")
    }

    @Test func withoutACityDatabaseTheFirstCountryOneAnswers() throws {
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Self.write(dir, "z.mmdb", type: "DBIP-Country-Lite", epoch: 1_000)
        let library = GeoIPLibrary(userFolder: dir, bundledFiles: [GeoIPTests.countryDB], worldMap: GeoIPTests.worldMap)
        #expect(library.info?.url.lastPathComponent == "z.mmdb")
        #expect(library.countryDatabaseURL?.standardizedFileURL == GeoIPTests.countryDB.standardizedFileURL)
        #expect(library.ownerDatabaseURL == nil)
    }

    @Test func theNewestNetworkDatabaseWinsWhereverItIs() throws {
        let dir = try GeoIPTests.temporaryFolder(), bundle = try GeoIPTests.temporaryFolder()
        defer { [dir, bundle].forEach { try? FileManager.default.removeItem(at: $0) } }
        let name = CityDatabase.Edition.asn.fileName, bundled = bundle.appendingPathComponent(name)
        try Self.write(dir, name, type: "DBIP-ASN-Lite", epoch: 2_000)
        func chosen() -> URL? { GeoIPLibrary(userFolder: dir, bundledFiles: [bundled], worldMap: .empty).ownerDatabaseURL?.standardizedFileURL }
        for (epoch, expected) in [(1_000, dir.appendingPathComponent(name)), (2_000, dir.appendingPathComponent(name)), (3_000, bundled)] as [(UInt32, URL)] {
            try Self.write(bundle, name, type: "DBIP-ASN-Lite", epoch: epoch)
            #expect(chosen() == expected.standardizedFileURL, "\(epoch)")
        }
    }

    @Test func theBundledNetworkDatabaseNamesNetworks() throws {
        let library = GeoIPLibrary(userFolder: URL(fileURLWithPath: "/nonexistent-\(UUID().uuidString)"),
                                   bundledFiles: [GeoIPTests.networkDB, GeoIPTests.countryDB], worldMap: GeoIPTests.worldMap)
        #expect(library.info?.url == GeoIPTests.countryDB && library.countryDatabaseURL == GeoIPTests.countryDB)
        let networks = NetworkOwnerDatabase(contentsOf: library.ownerDatabaseURL)
        for (ip, number) in [("151.101.1.69", 54113), ("8.8.8.8", 15169), ("1.1.1.1", 13335), ("2606:4700:4700::1111", 13335)] {
            #expect(networks.owner(ip: ip)?.number == number, "\(ip)")
        }
        #expect(networks.owner(ip: "192.168.1.4") == nil)
    }

    @Test func theDownloadedFileIsMarkedAndRemoved() throws {
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        try Self.write(dir, CityDatabase.fileName, type: "DBIP-City-Lite", epoch: 1_000)
        let library = GeoIPLibrary(userFolder: dir, bundledFiles: [GeoIPTests.countryDB], worldMap: GeoIPTests.worldMap)
        #expect(library.info?.isDownloaded == true)
        #expect(library.downloadedFileURL == dir.appendingPathComponent(CityDatabase.fileName))
        let left = try library.removeDownloaded()
        #expect(left?.isCityLevel == false && left?.url == GeoIPTests.countryDB)
        #expect(!FileManager.default.fileExists(atPath: library.downloadedFileURL.path))
        #expect(try library.removeDownloaded()?.url == GeoIPTests.countryDB)
    }

    @Test func noDatabaseAtAll() {
        let library = GeoIPLibrary(userFolder: URL(fileURLWithPath: "/nonexistent-\(UUID().uuidString)"), bundledFiles: [], worldMap: .empty)
        #expect(library.info == nil && library.countryDatabaseURL == nil && library.lookup(ip: "8.8.8.8") == nil)
        #expect(library.reload() == nil)
    }
}
