import ENGFRust
import Foundation

public enum MMDBError: Error, Equatable, Sendable {
    case metadataNotFound, unsupportedRecordSize(Int), corrupt(String)
}

public struct MMDBPlace: Sendable, Equatable {
    public var countryCode: String?
    public var countryName: String?
    public var city: String?
    public var region: String?
    public var coordinates: GeoPoint?
    public var owner: String?
    public var ownerNumber: Double?

    var knownCountryCode: String? { countryCode == "ZZ" ? nil : countryCode }
}

private extension MMDBPlace {
    init(_ found: EngfMmdbPlace, in file: UnsafeRawBufferPointer) {
        let has = { (part: EngfMmdbPart) in found.found & part.rawValue != 0 }
        let text = { (part: EngfMmdbPart, item: EngfMmdbItem) in has(part) ? MMDBReader.string(item, in: file) : nil }
        self.init(countryCode: text(EngfMmdbCountry, found.country), countryName: text(EngfMmdbCountryName, found.country_name),
                  city: text(EngfMmdbCity, found.city), region: text(EngfMmdbRegion, found.region),
                  coordinates: has(EngfMmdbCoordinates) ? GeoPoint(longitude: found.longitude, latitude: found.latitude) : nil,
                  owner: text(EngfMmdbOwner, found.owner), ownerNumber: has(EngfMmdbOwnerNumber) ? found.owner_number : nil)
    }
}

public final class MMDBReader: Sendable {
    public struct Metadata: Sendable {
        public var databaseType: String
        public var description: String?
        public var buildEpoch: Date
        public var nodeCount: Int, recordSize: Int, ipVersion: Int

        fileprivate init(_ head: EngfMmdbHead, in file: UnsafeRawBufferPointer) {
            databaseType = MMDBReader.string(head.database_type, in: file)
            description = head.has_description ? MMDBReader.string(head.description, in: file) : nil
            buildEpoch = Date(timeIntervalSince1970: head.build_epoch)
            nodeCount = Int(head.node_count)
            recordSize = Int(head.record_size)
            ipVersion = Int(head.ip_version)
        }
    }

    public let metadata: Metadata
    private let file: Data
    private let head: EngfMmdbHead

    public convenience init(url: URL) throws {
        try self.init(data: PrivateFile.data(url))
    }

    public init(data: Data) throws {
        let opened = try data.withUnsafeBytes { bytes in
            var head = EngfMmdbHead(), detail: Int64 = 0
            let fault = engf_mmdb_open(bytes.firstByte, bytes.count, &head, &detail)
            guard fault == EngfMmdbRead.rawValue else { throw Self.failure(fault, detail: Int(detail)) }
            return (head: head, metadata: Metadata(head, in: bytes))
        }
        head = opened.head
        metadata = opened.metadata
        file = data
    }

    public func place(_ text: String) -> MMDBPlace? {
        Self.addressBytes(text).flatMap(place(bytes:))
    }

    func place(of address: IPAddress, written text: String) -> MMDBPlace? {
        if let server = address.behindNAT64 { place(bytes: server.bytes) } else { place(text) }
    }

    public func place(bytes address: [UInt8]) -> MMDBPlace? {
        file.withUnsafeBytes { bytes in
            var found = EngfMmdbPlace()
            let isKnown = withUnsafePointer(to: head) { engf_mmdb_place($0, bytes.firstByte, bytes.count, address, address.count, &found) }
            return isKnown ? MMDBPlace(found, in: bytes) : nil
        }
    }

    fileprivate static func string(_ item: EngfMmdbItem, in buffer: UnsafeRawBufferPointer) -> String {
        guard let start = Int(exactly: item.bits), case let (end, overflow) = start.addingReportingOverflow(Int(item.size)),
              !overflow, end <= buffer.count else { return "" }
        return String(decoding: UnsafeRawBufferPointer(rebasing: buffer[start..<end]), as: UTF8.self)
    }

    private static let corruptions: [UInt32: String] = [
        EngfMmdbMissingKeys.rawValue: "metadata is missing required keys", EngfMmdbTreeTooLarge.rawValue: "search tree exceeds file size",
        EngfMmdbTooDeep.rawValue: "nesting too deep", EngfMmdbTooLarge.rawValue: "record too large",
        EngfMmdbTextPastEnd.rawValue: "string past end of file", EngfMmdbBytesPastEnd.rawValue: "bytes past end of file",
        EngfMmdbDoubleSize.rawValue: "bad double size", EngfMmdbUnsignedSize.rawValue: "bad unsigned integer size",
        EngfMmdbWideSize.rawValue: "bad uint128 size", EngfMmdbSignedSize.rawValue: "bad int32 size",
        EngfMmdbFloatSize.rawValue: "bad float size", EngfMmdbKeyNotText.rawValue: "map key is not a string",
    ]

    private static func failure(_ fault: UInt32, detail: Int) -> MMDBError {
        if fault == EngfMmdbNoMetadata.rawValue { return .metadataNotFound }
        if fault == EngfMmdbRecordSize.rawValue { return .unsupportedRecordSize(detail) }
        if fault == EngfMmdbUnknownType.rawValue { return .corrupt("unknown data type \(detail)") }
        return .corrupt(corruptions[fault] ?? "read past end of file")
    }

    static func addressBytes(_ text: String) -> [UInt8]? {
        var buffer = [UInt8](repeating: 0, count: 16)
        if inet_pton(AF_INET, text, &buffer) == 1 { return Array(buffer.prefix(4)) }
        let host = text.split(separator: "%", maxSplits: 1).first.map(String.init) ?? text
        return inet_pton(AF_INET6, host, &buffer) == 1 ? buffer : nil
    }
}

private extension UnsafeRawBufferPointer {
    var firstByte: UnsafePointer<UInt8>? { baseAddress?.assumingMemoryBound(to: UInt8.self) }
}
