import Foundation
import Testing
@testable import ENGFCore

@Suite("Network card makers in the library") struct OuiDifferentialTests {
    private static let registryURL = GeoIPTests.root.appendingPathComponent("Resources/OUI/oui.tsv")

    private func compare(_ mac: String, _ registry: OuiRegistry, _ reference: ReferenceOuiPrefix) {
        #expect(OuiPrefix.canonicalMAC(mac) == ReferenceOuiPrefix.canonicalMAC(mac), "\(mac.debugDescription)")
        #expect(OuiPrefix.prefix(ofMAC: mac) == ReferenceOuiPrefix.prefix(ofMAC: mac), "\(mac.debugDescription)")
        #expect(OuiPrefix.isLocallyAdministered(mac) == ReferenceOuiPrefix.isLocallyAdministered(mac), "\(mac.debugDescription)")
        #expect(registry.vendor(forMAC: mac) == reference.vendor(forMAC: mac), "\(mac.debugDescription)")
    }

    @Test func everyBlockOfTheBundledRegistryHasItsMaker() throws {
        let text = try String(contentsOf: Self.registryURL, encoding: .utf8)
        let registry = OuiRegistry(text), reference = ReferenceOuiPrefix(text)
        #expect(OuiPrefix.entryCount == ReferenceOuiPrefix.entryCount)
        for prefix in ReferenceOuiPrefix.table.keys { compare(prefix + "0A0B0C", registry, reference) }
        for line in text.split(separator: "\n") {
            let mac = line.prefix { $0 != "\t" }.padding(toLength: 12, withPad: "7", startingAt: 0)
            #expect(registry.vendor(forMAC: mac) == reference.vendor(forMAC: mac), "\(mac)")
        }
    }

    @Test(arguments: 1...4) func readsGeneratedAddressesAndRegistries(seed: UInt64) {
        var random = SplitMix64(seed: seed)
        func pick<T>(_ from: [T]) -> T { from[random.nextInt(below: from.count)] }
        let digits = Array("0123456789abcdefABCDEF").map(String.init), strange = ["Ａ", "ｆ", "０", "g", "", " ", "\u{301}", "é", "\n", "\r\n", "0x", "-", ":", "٣", "\u{200d}", "\0"]
        func hex(_ count: Int) -> String { (0..<count).map { _ in random.nextInt(below: 150) == 0 ? pick(strange) : pick(digits) }.joined() }
        let blocks = ["FCFCFC", "fcfcfc", "A4C138", "0123AB"]
        var lines: [String] = []
        for _ in 0..<300 {
            let prefix = pick(blocks) + pick(["", "1", "12", "123", "1234", "A", "AB1"])
            lines.append(pick(["", "", "", "\t", "\t\t"]) + prefix + pick(["\t", "\t", "\t", "\t\t", " ", ""]) + pick(["Żółw", "Cafe\u{301}", "", "Long " + String(repeating: "ż", count: 100), "Maker \(random.nextInt(below: 40))"]))
        }
        let text = lines.joined(separator: pick(["\n", "\n\n"]))
        let registry = OuiRegistry(text), reference = ReferenceOuiPrefix(text)
        for _ in 0..<3_000 {
            var flat = random.nextInt(below: 3) == 0 ? hex(12) : pick(blocks) + pick(["1", "A"]) + pick(["2", "B"]) + pick(["3", "1"]) + hex(3)
            if random.nextInt(below: 3) > 0 {
                let separators = pick([[":"], ["-"], [":", "-"]])
                let characters = Array(flat)
                flat = stride(from: 0, to: characters.count, by: 2).map { String(characters[$0..<min($0 + 2, characters.count)]) }
                    .map { random.nextInt(below: 8) == 0 ? String($0.dropFirst()) : $0 }.reduce(into: "") { $0 += ($0.isEmpty ? "" : pick(separators)) + $1 }
            }
            compare(pick(["", "", "", " ", "0x", "\t0x", "\n", "\u{3000}", "0X"]) + flat + pick(["", "", "", " ", "\t", "\n", ":"]), registry, reference)
        }
    }

    @Test func trimsTheSameCharacters() {
        for scalar in (0...0xFFFF).compactMap(UnicodeScalar.init) {
            let mac = "\(scalar)1:2:3:4:5:6"
            if OuiPrefix.canonicalMAC(mac) != ReferenceOuiPrefix.canonicalMAC(mac) { Issue.record("U+\(String(scalar.value, radix: 16))") }
        }
    }
}

@Suite("MaxMind databases in the library") struct MMDBDifferentialTests {
    static func same(_ a: MMDBPlace?, _ b: MMDBPlace?) -> Bool {
        guard let a, let b else { return a == nil && b == nil }
        let bits = { (place: MMDBPlace) in [place.coordinates?.latitude, place.coordinates?.longitude, place.ownerNumber].map { $0?.bitPattern } }
        return a.countryCode == b.countryCode && a.countryName == b.countryName && a.city == b.city && a.region == b.region
            && a.owner == b.owner && bits(a) == bits(b)
    }

    private static func place(_ reader: ReferenceMMDBReader, _ address: [UInt8]) -> MMDBPlace? {
        ReferenceGeoIP.place(of: reader.lookup(bytes: address))
    }

    @discardableResult
    private func compare(_ data: Data, addresses: [[UInt8]], _ what: @autoclosure () -> String) -> Bool {
        let new = Result { try MMDBReader(data: data) }, old = Result { try ReferenceMMDBReader(data: data) }
        switch (new, old) {
        case (.failure(let a), .failure(let b)):
            if a as? MMDBError != b as? MMDBError { Issue.record("\(a), was \(b): \(what())") }
            return false
        case (.success(let a), .success(let b)):
            let m = a.metadata, n = b.metadata
            if m.nodeCount != n.nodeCount || m.recordSize != n.recordSize || m.ipVersion != n.ipVersion || m.databaseType != n.databaseType
                || m.description != n.description || m.buildEpoch.timeIntervalSince1970.bitPattern != n.buildEpoch.timeIntervalSince1970.bitPattern {
                Issue.record("\(m), was \(n): \(what())")
            }
            for address in addresses where !Self.same(a.place(bytes: address), Self.place(b, address)) { Issue.record("\(address): \(what())") }
            return true
        default:
            Issue.record("\(new), was \(old): \(what())")
            return false
        }
    }

    @Test func theBundledDatabaseAnswersTheSame() throws {
        var random = SplitMix64(seed: 7)
        let new = try MMDBReader(url: GeoIPTests.countryDB), old = try ReferenceMMDBReader(url: GeoIPTests.countryDB)
        #expect(new.metadata.databaseType == old.metadata.databaseType && new.metadata.buildEpoch == old.metadata.buildEpoch)
        var found = 0
        for i in 0..<20_000 {
            var bytes = (0..<(i % 3 == 0 ? 16 : 4)).map { _ in UInt8(truncatingIfNeeded: random.next()) }
            if bytes.count == 16 { bytes[0] = 0x20 | bytes[0] & 1; bytes[1] &= 0x1f }
            let place = new.place(bytes: bytes)
            found += place?.countryCode == nil ? 0 : 1
            #expect(Self.same(place, Self.place(old, bytes)), "\(bytes)")
        }
        #expect(found > 1_000)
        for text in ["1.1.1.1", "::ffff:8.8.8.8", "::", "2001:4860:4860::8888%en0", "%2001:4860:4860::8888", "", "example", " 1.1.1.1", "1.1.1.1\0x"] {
            #expect(Self.same(new.place(text), ReferenceGeoIP.place(of: old.lookup(text))), "\(text)")
        }
        #expect(new.place(bytes: [1, 2, 3]) == nil)
    }

    @Test(arguments: [24, 28, 32], [4, 6]) func wholeTruncatedAndDamagedFiles(recordSize: Int, ipVersion: Int) {
        var random = SplitMix64(seed: UInt64(recordSize * ipVersion))
        var maker = Maker(random: SplitMix64(seed: random.next())), opened = 0
        for round in 0..<12 {
            let (file, addresses) = maker.database(recordSize: recordSize, ipVersion: ipVersion)
            #expect(compare(file, addresses: addresses, "whole"))
            #expect(compare((Data([1, 2, 3]) + file).dropFirst(3), addresses: addresses, "part"))
            for end in stride(from: round, to: file.count, by: max(7, file.count / 200)) { compare(file.prefix(end), addresses: [], "first \(end) bytes") }
            for _ in 0..<150 {
                var damaged = file
                var changes: [String] = []
                for _ in 0...random.nextInt(below: 3) {
                    let at = random.nextInt(below: file.count)
                    damaged[at] = random.nextInt(below: 3) == 0 ? [0, 0xff, 0x20, 0x1f][random.nextInt(below: 4)] : UInt8(truncatingIfNeeded: random.next())
                    changes.append("\(at): \(damaged[at])")
                }
                opened += compare(damaged, addresses: addresses, changes.joined(separator: ", ")) ? 1 : 0
            }
        }
        #expect(opened > 500)
    }

    private struct Maker {
        var random: SplitMix64

        private mutating func below(_ bound: Int) -> Int { random.nextInt(below: bound) }

        private func control(_ type: Int, _ size: Int) -> [UInt8] {
            let (low, more): (Int, [UInt8]) = switch size {
            case ..<29: (size, [])
            case ..<285: (29, [UInt8(size - 29)])
            case ..<65_821: (30, big(size - 285, 2))
            default: (31, big(size - 65_821, 3))
            }
            return (type < 8 ? [UInt8(type << 5 | low)] : [UInt8(low), UInt8(type - 7)]) + more
        }

        private func big(_ value: Int, _ bytes: Int) -> [UInt8] { (0..<bytes).reversed().map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) } }

        private func pointer(to target: Int) -> [UInt8] {
            switch target {
            case ..<2_048: [UInt8(1 << 5 | target >> 8), UInt8(target & 0xff)]
            case ..<526_336: [UInt8(1 << 5 | 1 << 3 | (target - 2_048) >> 16)] + big(target - 2_048, 2)
            default: [UInt8(1 << 5 | 2 << 3 | (target - 526_336) >> 24)] + big(target - 526_336, 3)
            }
        }

        private func text(_ text: String) -> [UInt8] { control(2, text.utf8.count) + Array(text.utf8) }

        private mutating func bytes(_ count: Int) -> [UInt8] { (0..<count).map { _ in UInt8(truncatingIfNeeded: random.next()) } }

        private mutating func value(_ depth: Int, earlier: [Int]) -> [UInt8] {
            switch below(depth > 3 ? 10 : 14) {
            case 0: return text(["", "PL", "Żółw", String(repeating: "x", count: 40), String(repeating: "y", count: 300)][below(5)])
            case 1: return control(2, 3) + bytes(3)
            case 2: return control(3, 8) + bytes(8)
            case 3: let n = [0, 5, 30][below(3)]; return control(4, n) + bytes(n)
            case 4: let n = below(9); return control([5, 6, 9][below(3)], n) + bytes(n)
            case 5: let n = below(17); return control(10, n) + bytes(n)
            case 6: let n = below(5); return control(8, n) + bytes(n)
            case 7: return control(14, below(2))
            case 8: return control(15, 4) + bytes(4)
            case 9, 10:
                guard !earlier.isEmpty else { return text("first") }
                let target = earlier[below(earlier.count)]
                return below(4) == 0 ? [1 << 5 | 3 << 3] + big(target, 4) : pointer(to: target)
            case 11:
                let count = [below(4), 33][below(8) / 7]
                return (0..<count).reduce(control(11, count)) { out, _ in out + value(depth + 1, earlier: earlier) }
            default:
                let count = below(5)
                return (0..<count).reduce(control(7, count)) { out, _ in out + text(["en", "a", "b", "iso_code"][below(4)]) + value(depth + 1, earlier: earlier) }
            }
        }

        private func map(_ pairs: [(String, [UInt8])]) -> [UInt8] {
            pairs.reduce(control(7, pairs.count)) { $0 + text($1.0) + $1.1 }
        }

        private mutating func part(_ make: (inout Self) -> [UInt8], earlier: [Int]) -> [UInt8] {
            below(5) == 0 ? value(2, earlier: earlier) : make(&self)
        }

        private mutating func some(_ pairs: [(String, [UInt8])], keepOneIn: Int = 5) -> [UInt8] {
            var kept: [(String, [UInt8])] = []
            for pair in pairs where below(keepOneIn) > 0 { kept.append(pair) }
            return map(kept)
        }

        private mutating func names(earlier: [Int]) -> [UInt8] {
            let english = part({ $0.text(["Poland", "", "Żółw", "Gdańsk"][$0.below(4)]) }, earlier: earlier)
            return some([("de", text("x")), ("en", english)])
        }

        private mutating func number(earlier: [Int]) -> [UInt8] {
            switch below(5) {
            case 0: control(3, 8) + bytes(8)
            case 1: control(15, 4) + bytes(4)
            case 2: control(5, 2) + bytes(2)
            case 3: control(8, 4) + bytes(4)
            default: value(2, earlier: earlier)
            }
        }

        private mutating func country(earlier: [Int]) -> [UInt8] {
            let code = part({ $0.text(["PL", "US", "", "XK"][$0.below(4)]) }, earlier: earlier)
            let names = names(earlier: earlier)
            return some([("iso_code", code), ("names", names)])
        }

        private mutating func subdivisions(earlier: [Int]) -> [UInt8] {
            let count = below(3)
            var out = control(11, count)
            for _ in 0..<count {
                let names = names(earlier: earlier)
                out += map([("names", names)])
            }
            return out
        }

        private mutating func placeRecord(earlier: [Int]) -> [UInt8] {
            let country = part({ $0.country(earlier: earlier) }, earlier: earlier)
            let registered = part({ $0.country(earlier: earlier) }, earlier: earlier)
            let city = part({ maker in let names = maker.names(earlier: earlier); return maker.map([("names", names)]) }, earlier: earlier)
            let subdivisions = part({ $0.subdivisions(earlier: earlier) }, earlier: earlier)
            let latitude = number(earlier: earlier), longitude = number(earlier: earlier)
            let location = part({ $0.some([("latitude", latitude), ("longitude", longitude)], keepOneIn: 6) }, earlier: earlier)
            let ownerNumber = number(earlier: earlier)
            let owner = part({ $0.text("Owner") }, earlier: earlier)
            var pairs: [(String, [UInt8])] = []
            for pair in [("country", country), ("registered_country", registered), ("city", city), ("subdivisions", subdivisions),
                         ("location", location), ("autonomous_system_number", ownerNumber), ("autonomous_system_organization", owner)]
            where below(3) > 0 {
                pairs.insert(pair, at: below(pairs.count + 1))
            }
            if !pairs.isEmpty, below(4) == 0 { pairs.insert(pairs[below(pairs.count)], at: below(pairs.count + 1)) }
            return map(pairs)
        }

        mutating func database(recordSize: Int, ipVersion: Int) -> (Data, [[UInt8]]) {
            var section: [UInt8] = [], starts: [Int] = []
            for i in 0..<12 {
                starts.append(section.count)
                section += below(2) == 0 ? placeRecord(earlier: Array(starts.dropLast())) : value(0, earlier: Array(starts.dropLast()))
                if i == 5 { section += bytes(below(2) * 2_100) }
                if i == 8, below(6) == 0 { section += [UInt8](repeating: 0, count: 530_000) }
            }
            var nodes = [[-1, -1]], addresses: [[UInt8]] = []
            for i in 0..<10 {
                let isShort = ipVersion == 4 || i % 2 == 0
                let address = bytes(isShort ? 4 : 16)
                let path = (isShort && ipVersion == 6 ? [UInt8](repeating: 0, count: 12) : []) + address
                addresses.append(address)
                if isShort { addresses.append([UInt8](repeating: 0, count: 10) + [0xff, 0xff] + address) }
                let length = path.count * 8 - below(12)
                var node = 0
                for bit in 0..<length {
                    let side = Int(path[bit >> 3] >> (7 - UInt8(bit & 7))) & 1
                    if nodes[node][side] < -1 { break }
                    if bit == length - 1 { nodes[node][side] = -2 - starts[below(starts.count)]; break }
                    if nodes[node][side] == -1 { nodes.append([-1, -1]); nodes[node][side] = nodes.count - 1 }
                    node = nodes[node][side]
                }
            }
            addresses += [bytes(4), bytes(16), bytes(5), []]
            var file: [UInt8] = []
            for node in nodes {
                let records = node.map { $0 == -1 ? nodes.count : $0 < -1 ? nodes.count + 16 - $0 - 2 : $0 }
                switch recordSize {
                case 28: file += big(records[0], 3) + [UInt8((records[0] >> 24) << 4 | records[1] >> 24)] + big(records[1], 3)
                default: file += big(records[0], recordSize / 8) + big(records[1], recordSize / 8)
                }
            }
            file += [UInt8](repeating: 0, count: 16) + section + [0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8)
            let metadata: [(String, [UInt8])] = [
                ("node_count", control(6, 4) + big(nodes.count, 4)), ("record_size", control(5, 2) + big(recordSize, 2)), ("ip_version", control(5, 2) + big(ipVersion, 2)),
                ("database_type", text("Test")), ("build_epoch", control(9, 8) + big(1_790_000_000, 8)), ("languages", control(11, 2) + text("en") + text("pl")),
                ("description", control(7, 2) + text("pl") + text("Próba") + text("en") + text("Test")),
            ]
            file += metadata.reduce(control(7, metadata.count)) { $0 + text($1.0) + $1.1 }
            return (Data(file), addresses)
        }
    }
}
