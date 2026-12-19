import Foundation
@testable import ENGFCore


indirect enum ReferenceMMDBValue: Sendable, Equatable {
    case string(String)
    case double(Double)
    case bytes(Data)
    case uint(UInt64)
    case int(Int64)
    case bool(Bool)
    case map([String: ReferenceMMDBValue])
    case array([ReferenceMMDBValue])

    subscript(key: String) -> ReferenceMMDBValue? {
        if case .map(let m) = self { return m[key] }
        return nil
    }

    var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    var doubleValue: Double? {
        switch self {
        case .double(let d): return d
        case .uint(let u): return Double(u)
        case .int(let i): return Double(i)
        default: return nil
        }
    }
}

final class ReferenceMMDBReader: Sendable {
    struct Metadata: Sendable {
        let nodeCount: Int
        let recordSize: Int
        let ipVersion: Int
        let databaseType: String
        let buildEpoch: Date
        let description: String?
    }

    let metadata: Metadata
    private let data: Data
    private let searchTreeSize: Int
    private let dataSectionStart: Int
    private let ipv4Start: Int

    private static let marker = Data([0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8))
    private static let maxDepth = 64
    private static let maxValues = 4_096

    convenience init(url: URL) throws {
        try self.init(data: Data(contentsOf: url, options: .alwaysMapped))
    }

    init(data: Data) throws {
        self.data = data
        let searchFrom = max(data.startIndex, data.endIndex - 128 * 1024)
        guard let range = data.range(of: Self.marker, options: .backwards, in: searchFrom..<data.endIndex) else {
            throw MMDBError.metadataNotFound
        }
        var cursor = range.upperBound - data.startIndex
        var left = Self.maxValues
        let meta = try Self.decode(data, at: &cursor, base: cursor, depth: 0, left: &left)
        guard let nodeCount = meta["node_count"]?.doubleValue.flatMap(Int.init(exactly:)), (0...data.count).contains(nodeCount),
              let recordSize = meta["record_size"]?.doubleValue.flatMap(Int.init(exactly:)),
              let ipVersion = meta["ip_version"]?.doubleValue.flatMap(Int.init(exactly:)) else {
            throw MMDBError.corrupt("metadata is missing required keys")
        }
        guard [24, 28, 32].contains(recordSize) else { throw MMDBError.unsupportedRecordSize(recordSize) }
        let epoch = meta["build_epoch"]?.doubleValue ?? 0
        metadata = Metadata(
            nodeCount: nodeCount,
            recordSize: recordSize,
            ipVersion: ipVersion,
            databaseType: meta["database_type"]?.stringValue ?? "",
            buildEpoch: Date(timeIntervalSince1970: epoch),
            description: meta["description"]?["en"]?.stringValue
        )
        searchTreeSize = nodeCount * recordSize * 2 / 8
        dataSectionStart = searchTreeSize + 16
        guard dataSectionStart <= data.count else { throw MMDBError.corrupt("search tree exceeds file size") }

        var node = 0
        if ipVersion == 6 {
            for _ in 0..<96 where node < nodeCount {
                node = Self.record(data, node: node, bit: 0, recordSize: recordSize)
            }
        }
        ipv4Start = node
    }

    func lookup(_ address: String) -> ReferenceMMDBValue? {
        guard let bytes = Self.parse(address) else { return nil }
        return lookup(bytes: bytes)
    }

    func lookup(bytes: [UInt8]) -> ReferenceMMDBValue? {
        var bytes = bytes
        if bytes.count == 16, bytes[0..<10].allSatisfy({ $0 == 0 }), bytes[10] == 0xFF, bytes[11] == 0xFF {
            bytes = Array(bytes[12...])
        }
        var node: Int
        switch bytes.count {
        case 4: node = ipv4Start
        case 16:
            guard metadata.ipVersion == 6 else { return nil }
            node = 0
        default: return nil
        }
        let nodeCount = metadata.nodeCount
        for i in 0..<(bytes.count * 8) {
            if node >= nodeCount { break }
            let bit = Int(bytes[i >> 3] >> (7 - UInt8(i & 7))) & 1
            node = Self.record(data, node: node, bit: bit, recordSize: metadata.recordSize)
        }
        guard node > nodeCount else { return nil }
        var cursor = node - nodeCount + searchTreeSize
        guard cursor >= dataSectionStart, cursor < data.count else { return nil }
        var left = Self.maxValues
        return try? Self.decode(data, at: &cursor, base: dataSectionStart, depth: 0, left: &left)
    }

    static func parse(_ address: String) -> [UInt8]? {
        var v4 = in_addr()
        if inet_pton(AF_INET, address, &v4) == 1 {
            return withUnsafeBytes(of: &v4) { Array($0) }
        }
        var v6 = in6_addr()
        let bare = address.split(separator: "%", maxSplits: 1).first.map(String.init) ?? address
        if inet_pton(AF_INET6, bare, &v6) == 1 {
            return withUnsafeBytes(of: &v6) { Array($0) }
        }
        return nil
    }


    private static func record(_ data: Data, node: Int, bit: Int, recordSize: Int) -> Int {
        let base = data.startIndex + node * recordSize / 4
        func b(_ offset: Int) -> Int { Int(data[base + offset]) }
        switch recordSize {
        case 24:
            let o = bit * 3
            return b(o) << 16 | b(o + 1) << 8 | b(o + 2)
        case 28:
            if bit == 0 {
                return (b(3) & 0xF0) << 20 | b(0) << 16 | b(1) << 8 | b(2)
            }
            return (b(3) & 0x0F) << 24 | b(4) << 16 | b(5) << 8 | b(6)
        default:
            let o = bit * 4
            return b(o) << 24 | b(o + 1) << 16 | b(o + 2) << 8 | b(o + 3)
        }
    }


    private static func decode(_ data: Data, at cursor: inout Int, base: Int, depth: Int, left: inout Int) throws -> ReferenceMMDBValue {
        guard depth < maxDepth else { throw MMDBError.corrupt("nesting too deep") }
        guard left > 0 else { throw MMDBError.corrupt("record too large") }
        left -= 1
        func byte(_ offset: Int) throws -> Int {
            guard offset >= 0, offset < data.count else { throw MMDBError.corrupt("read past end of file") }
            return Int(data[data.startIndex + offset])
        }
        func uint(_ offset: Int, _ length: Int) throws -> UInt64 {
            var v: UInt64 = 0
            for i in 0..<length { v = v << 8 | UInt64(try byte(offset + i)) }
            return v
        }

        let control = try byte(cursor)
        cursor += 1
        var type = control >> 5

        if type == 1 {
            let sizeBits = (control >> 3) & 0x3
            let low = control & 0x7
            let pointer: Int
            switch sizeBits {
            case 0: pointer = low << 8 | (try byte(cursor))
            case 1: pointer = (low << 16 | Int(try uint(cursor, 2))) + 2048
            case 2: pointer = (low << 24 | Int(try uint(cursor, 3))) + 526_336
            default: pointer = Int(try uint(cursor, 4))
            }
            cursor += sizeBits + 1
            var target = base + pointer
            return try decode(data, at: &target, base: base, depth: depth + 1, left: &left)
        }

        if type == 0 {
            type = (try byte(cursor)) + 7
            cursor += 1
        }

        var size = control & 0x1F
        switch size {
        case 29: size = 29 + (try byte(cursor)); cursor += 1
        case 30: size = 285 + Int(try uint(cursor, 2)); cursor += 2
        case 31: size = 65_821 + Int(try uint(cursor, 3)); cursor += 3
        default: break
        }

        switch type {
        case 2:
            guard cursor + size <= data.count else { throw MMDBError.corrupt("string past end of file") }
            let start = data.startIndex + cursor
            cursor += size
            return .string(String(decoding: data[start..<start + size], as: UTF8.self))
        case 3:
            guard size == 8 else { throw MMDBError.corrupt("bad double size") }
            let bits = try uint(cursor, 8)
            cursor += 8
            return .double(Double(bitPattern: bits))
        case 4:
            guard cursor + size <= data.count else { throw MMDBError.corrupt("bytes past end of file") }
            let start = data.startIndex + cursor
            cursor += size
            return .bytes(Data(data[start..<start + size]))
        case 5, 6, 9:
            guard size <= 8 else { throw MMDBError.corrupt("bad unsigned integer size") }
            let v = try uint(cursor, size)
            cursor += size
            return .uint(v)
        case 10:
            guard size <= 16 else { throw MMDBError.corrupt("bad uint128 size") }
            let skip = max(0, size - 8)
            let v = try uint(cursor + skip, size - skip)
            cursor += size
            return .uint(v)
        case 8:
            guard size <= 4 else { throw MMDBError.corrupt("bad int32 size") }
            let raw = UInt32(truncatingIfNeeded: try uint(cursor, size))
            cursor += size
            return .int(Int64(Int32(bitPattern: raw)))
        case 7:
            var map: [String: ReferenceMMDBValue] = [:]
            map.reserveCapacity(min(size, 1024))
            for _ in 0..<size {
                guard case .string(let key) = try decode(data, at: &cursor, base: base, depth: depth + 1, left: &left) else {
                    throw MMDBError.corrupt("map key is not a string")
                }
                map[key] = try decode(data, at: &cursor, base: base, depth: depth + 1, left: &left)
            }
            return .map(map)
        case 11:
            var array: [ReferenceMMDBValue] = []
            array.reserveCapacity(min(size, 1024))
            for _ in 0..<size {
                array.append(try decode(data, at: &cursor, base: base, depth: depth + 1, left: &left))
            }
            return .array(array)
        case 14:
            return .bool(size != 0)
        case 15:
            guard size == 4 else { throw MMDBError.corrupt("bad float size") }
            let bits = UInt32(try uint(cursor, 4))
            cursor += 4
            return .double(Double(Float(bitPattern: bits)))
        default:
            throw MMDBError.corrupt("unknown data type \(type)")
        }
    }
}

struct ReferenceGeoIP {
    let reader: ReferenceMMDBReader
    let worldMap: WorldMap

    func resolve(_ ip: String) -> GeoLocation? {
        guard let address = IPAddress(ip) else { return nil }
        if address.bytes.allSatisfy({ $0 == 0 }) { return nil }
        if Self.isNonRoutable(address) { return .local }
        guard let record = reader.lookup(ip) else { return nil }
        guard let country = record["country"] ?? record["registered_country"],
              let code = country["iso_code"]?.stringValue else { return nil }
        let shape = worldMap.country(code: code)
        let name = country["names"]?["en"]?.stringValue ?? shape?.name
            ?? Locale(identifier: "en_US").localizedString(forRegionCode: code) ?? code
        let city = record["city"]?["names"]?["en"]?.stringValue ?? ""
        var region: String?
        if case .array(let subdivisions)? = record["subdivisions"] { region = subdivisions.first?["names"]?["en"]?.stringValue }
        if let lat = record["location"]?["latitude"]?.doubleValue, let lon = record["location"]?["longitude"]?.doubleValue {
            return GeoLocation(city: city, country: name, countryCode: code, latitude: lat, longitude: lon, region: region)
        }
        let point = shape?.labelPoint
        return GeoLocation(city: city, country: name, countryCode: code,
                           latitude: point?.latitude ?? 0, longitude: point?.longitude ?? 0)
    }

    func countryCode(_ ip: String) -> String? {
        guard let address = IPAddress(ip), !Self.isNonRoutable(address), let record = reader.lookup(ip) else { return nil }
        return (record["country"] ?? record["registered_country"])?["iso_code"]?.stringValue
    }

    func owner(_ ip: String) -> (number: Double?, organization: String)? {
        guard let address = IPAddress(ip), !Self.isNonRoutable(address), let record = reader.lookup(ip),
              let organization = record["autonomous_system_organization"]?.stringValue else { return nil }
        return (record["autonomous_system_number"]?.doubleValue, organization)
    }

    static func place(of record: ReferenceMMDBValue?) -> MMDBPlace? {
        guard let record else { return nil }
        let country = record["country"] ?? record["registered_country"]
        var region: String?
        if case .array(let subdivisions)? = record["subdivisions"] { region = subdivisions.first?["names"]?["en"]?.stringValue }
        var point: GeoPoint?
        if let lat = record["location"]?["latitude"]?.doubleValue, let lon = record["location"]?["longitude"]?.doubleValue {
            point = GeoPoint(longitude: lon, latitude: lat)
        }
        return MMDBPlace(countryCode: country?["iso_code"]?.stringValue, countryName: country?["names"]?["en"]?.stringValue,
                         city: record["city"]?["names"]?["en"]?.stringValue, region: region, coordinates: point,
                         owner: record["autonomous_system_organization"]?.stringValue,
                         ownerNumber: record["autonomous_system_number"]?.doubleValue)
    }

    static func isNonRoutable(_ address: IPAddress) -> Bool {
        nonRoutable.contains { $0.contains(address) }
    }

    static let nonRoutable: [CIDR] = [
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32",
        "::/127", "fc00::/7", "fe80::/10", "ff00::/8",
    ].compactMap { CIDR($0) }
}
