import Foundation
import Testing
@testable import ENGFCore

@Suite("GeoIP lookups in the library") struct GeoIPDifferentialTests {
    private static let edges: [String] = {
        var texts = ["0.0.0.0", "0.0.0.1", "0.255.255.255", "1.0.0.0", "9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0",
                     "100.63.255.255", "100.64.0.0", "100.127.255.255", "100.128.0.0", "126.255.255.255", "127.0.0.1", "128.0.0.0",
                     "169.253.255.255", "169.254.0.1", "169.255.0.0", "172.15.255.255", "172.16.0.0", "172.31.255.255", "172.32.0.0",
                     "192.167.255.255", "192.168.0.1", "192.169.0.0", "223.255.255.255", "224.0.0.1", "239.255.255.255", "240.0.0.0",
                     "255.255.255.254", "255.255.255.255", "::", "::1", "::2", "::3", "fbff:ffff::", "fc00::", "fdff:ffff::1", "fe00::",
                     "fe7f:ffff::", "fe80::1", "febf:ffff::", "fec0::", "feff::", "ff00::", "ff02::fb", "::ffff:8.8.8.8", "::ffff:10.0.0.1",
                     "::ffff:0.0.0.0", "::8.8.8.8", "64:ff9b::8.8.8.8", "2001:4860:4860::8888", "2a00:1450:4001::1", "2001:db8::1",
                     "fe80::1%en0", "2001:4860:4860::8888%en0", "%2001:4860:4860::8888", " 8.8.8.8", "8.8.8.8 ", "\t1.1.1.1",
                     "8.8.8.8\0x", "1.1.1.1/32", "01.1.1.1", "1.1.1", "1.1.1.256", "::ffff:1.1.1.1.1", "", "example.com", "Ｆ::1", "1.1.1.1\n"]
        for first in [1, 8, 23, 31, 41, 62, 77, 91, 104, 141, 151, 185, 203, 212] {
            texts += ["\(first).0.0.0", "\(first).255.255.255", "\(first).128.0.1"]
        }
        return texts
    }()

    private static func randomAddresses(seed: UInt64, count: Int) -> [String] {
        var random = SplitMix64(seed: seed)
        return (0..<count).map { i in
            let value = random.next()
            if i % 3 > 0 { return (0..<4).map { String(value >> ($0 * 8) & 0xff) }.joined(separator: ".") }
            let groups = (0..<8).map { _ in String(random.next() & 0xffff, radix: 16) }
            return ([String(0x2000 | value & 0x1fff, radix: 16)] + groups.dropFirst()).joined(separator: ":")
        }
    }

    private static func same(_ a: GeoLocation?, _ b: GeoLocation?) -> Bool {
        guard let a, let b else { return a == nil && b == nil }
        return a == b && a.latitude.bitPattern == b.latitude.bitPattern && a.longitude.bitPattern == b.longitude.bitPattern
    }

    private func compare(_ url: URL, addresses: [String]) throws -> (places: Int, countries: Int, owners: Int) {
        let geo = try MMDBGeoIP(databaseURL: url, worldMap: GeoIPTests.worldMap)
        let reference = ReferenceGeoIP(reader: try ReferenceMMDBReader(url: url), worldMap: GeoIPTests.worldMap)
        let countries = CountryDatabaseStore(contentsOf: url), owners = NetworkOwnerDatabase(contentsOf: url)
        var counts = (places: 0, countries: 0, owners: 0)
        for text in addresses {
            let place = geo.lookup(ip: text)
            let asked = IPAddress(text)?.behindNAT64?.description ?? text
            let hasCountry = reference.resolve(asked)?.countryCode != "ZZ"
            #expect(Self.same(place, hasCountry ? reference.resolve(asked) : nil), "\(text.debugDescription)")
            #expect(Self.same(geo.lookup(ip: text), place), "\(text.debugDescription)")
            let code = countries.countryCode(ip: text)
            #expect(code == (hasCountry ? reference.countryCode(asked) : nil), "\(text.debugDescription)")
            let owner = owners.owner(ip: text), old = reference.owner(asked)
            #expect(owner?.organization == old?.organization, "\(text.debugDescription)")
            if let number = old?.number, number.isFinite, abs(number) < 1e18 { #expect(owner?.number == Int(number), "\(text.debugDescription)") }
            counts.places += place?.hasCoordinates == true ? 1 : 0
            counts.countries += code == nil ? 0 : 1
            counts.owners += owner == nil ? 0 : 1
        }
        return counts
    }

    @Test func theBundledCountryDatabaseAnswersTheSame() throws {
        let counts = try compare(GeoIPTests.countryDB, addresses: Self.edges + Self.randomAddresses(seed: 11, count: 30_000))
        #expect(counts.places > 15_000 && counts.countries > 15_000)
    }

    @Test(.enabled(if: GeoIPTests.cityArchive != nil, "Set ENGF_CITY_DB_GZ to a DB-IP .mmdb.gz"))
    func aDownloadedDatabaseAnswersTheSame() throws {
        let archive = try #require(GeoIPTests.cityArchive)
        let dir = try GeoIPTests.temporaryFolder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("db.mmdb")
        try Gunzip.decompress(archive, to: file)
        let counts = try compare(file, addresses: Self.edges + Self.randomAddresses(seed: 12, count: 30_000))
        #expect(counts.countries > 5_000 || counts.owners > 5_000)
    }

    @Test func nonRoutableRangesAreTheSame() throws {
        var random = SplitMix64(seed: 3)
        for range in ReferenceGeoIP.nonRoutable + [try #require(CIDR("0.0.0.0/0")), try #require(CIDR("::/0"))] {
            let width = range.network.bytes.count
            for _ in 0..<2_000 {
                var bytes = range.network.bytes
                let flip = random.nextInt(below: width * 8)
                bytes[flip / 8] ^= 0x80 >> UInt8(flip % 8)
                for (i, value) in bytes.enumerated() where random.nextInt(below: 3) == 0 && i * 8 >= range.prefixLength {
                    bytes[i] = value | UInt8(truncatingIfNeeded: random.next())
                }
                for candidate in [range.network.bytes, bytes] {
                    let address = IPAddress(rawBytes: candidate)
                    #expect(MMDBGeoIP.isNonRoutable(address) == ReferenceGeoIP.isNonRoutable(address), "\(address)")
                }
            }
        }
        for first in 0...255 {
            for second in [0, 1, 63, 64, 127, 128, 168, 191, 192, 254, 255] {
                let v4 = IPAddress(rawBytes: [UInt8(first), UInt8(second), 0, 1])
                let v6 = IPAddress(rawBytes: [UInt8(first), UInt8(second)] + [UInt8](repeating: 0, count: 13) + [UInt8(second & 3)])
                #expect(MMDBGeoIP.isNonRoutable(v4) == ReferenceGeoIP.isNonRoutable(v4), "\(v4)")
                #expect(MMDBGeoIP.isNonRoutable(v6) == ReferenceGeoIP.isNonRoutable(v6), "\(v6)")
            }
        }
    }
}
