import ENGFRust
import Foundation

public indirect enum MMDBValue: Sendable, Equatable {
    case string(String)
    case double(Double)
    case bytes(Data)
    case uint(UInt64)
    case int(Int64)
    case bool(Bool)
    case map([String: MMDBValue])
    case array([MMDBValue])

    public subscript(key: String) -> MMDBValue? {
        if case .map(let m) = self { return m[key] }
        return nil
    }

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }

    public var doubleValue: Double? {
        switch self {
        case .double(let d): return d
        case .uint(let u): return Double(u)
        case .int(let i): return Double(i)
        default: return nil
        }
    }
}

public enum MMDBError: Error, Equatable, Sendable {
    case metadataNotFound
    case unsupportedRecordSize(Int)
    case corrupt(String)
}

public final class MMDBReader: Sendable {
    public struct Metadata: Sendable {
        public let nodeCount: Int
        public let recordSize: Int
        public let ipVersion: Int
        public let databaseType: String
        public let buildEpoch: Date
        public let description: String?
    }

    public let metadata: Metadata
    private let data: Data
    private let head: EngfMmdbHead
    private static let usualItems = 256

    public convenience init(url: URL) throws {
        try self.init(data: Data(contentsOf: url, options: .alwaysMapped))
    }

    public init(data: Data) throws {
        var head = EngfMmdbHead(), number: Int64 = 0
        metadata = try data.withUnsafeBytes { file in
            let fault = engf_mmdb_open(file.bytes, file.count, &head, &number)
            guard fault == EngfMmdbRead.rawValue else { throw Self.error(fault, number: Int(number)) }
            return Metadata(
                nodeCount: Int(head.node_count),
                recordSize: Int(head.record_size),
                ipVersion: Int(head.ip_version),
                databaseType: Self.text(head.database_type, in: file),
                buildEpoch: Date(timeIntervalSince1970: head.build_epoch),
                description: head.has_description ? Self.text(head.description, in: file) : nil
            )
        }
        self.data = data
        self.head = head
    }

    public func lookup(_ address: String) -> MMDBValue? {
        guard let bytes = Self.parse(address) else { return nil }
        return lookup(bytes: bytes)
    }

    public func lookup(bytes: [UInt8]) -> MMDBValue? {
        data.withUnsafeBytes { file in
            switch record(of: bytes, in: file, room: Self.usualItems) {
            case .read(let value): value
            case .needs(let room): if case .read(let value) = record(of: bytes, in: file, room: room) { value } else { nil }
            }
        }
    }

    private enum Answer { case read(MMDBValue?), needs(Int) }

    private func record(of address: [UInt8], in file: UnsafeRawBufferPointer, room: Int) -> Answer {
        withUnsafeTemporaryAllocation(of: EngfMmdbItem.self, capacity: room) { items in
            items.initialize(repeating: EngfMmdbItem())
            let count = withUnsafePointer(to: head) {
                engf_mmdb_lookup($0, file.bytes, file.count, address, address.count, items.baseAddress, items.count)
            }
            if count > room { return .needs(count) }
            var rest = items[..<count]
            return .read(Self.value(&rest, in: file))
        }
    }

    private static func value(_ items: inout Slice<UnsafeMutableBufferPointer<EngfMmdbItem>>, in file: UnsafeRawBufferPointer) -> MMDBValue? {
        guard let item = items.popFirst() else { return nil }
        switch EngfMmdbKind(rawValue: item.kind) {
        case EngfMmdbText: return .string(text(item, in: file))
        case EngfMmdbBytes: return .bytes(Data(bytes(item, in: file)))
        case EngfMmdbDouble: return .double(Double(bitPattern: item.bits))
        case EngfMmdbUnsigned: return .uint(item.bits)
        case EngfMmdbSigned: return .int(Int64(bitPattern: item.bits))
        case EngfMmdbBool: return .bool(item.bits != 0)
        case EngfMmdbMap:
            var map: [String: MMDBValue] = [:]
            map.reserveCapacity(Int(item.size))
            for _ in 0..<item.size {
                guard case .string(let key)? = value(&items, in: file), let value = value(&items, in: file) else { return nil }
                map[key] = value
            }
            return .map(map)
        case EngfMmdbArray:
            var array: [MMDBValue] = []
            array.reserveCapacity(Int(item.size))
            for _ in 0..<item.size {
                guard let value = value(&items, in: file) else { return nil }
                array.append(value)
            }
            return .array(array)
        default: return nil
        }
    }

    private static func bytes(_ item: EngfMmdbItem, in file: UnsafeRawBufferPointer) -> Slice<UnsafeRawBufferPointer> {
        file[Int(item.bits)..<Int(item.bits) + Int(item.size)]
    }

    private static func text(_ item: EngfMmdbItem, in file: UnsafeRawBufferPointer) -> String {
        String(decoding: bytes(item, in: file), as: UTF8.self)
    }

    private static func error(_ fault: UInt32, number: Int) -> MMDBError {
        switch EngfMmdbFault(rawValue: fault) {
        case EngfMmdbNoMetadata: .metadataNotFound
        case EngfMmdbRecordSize: .unsupportedRecordSize(number)
        case EngfMmdbMissingKeys: .corrupt("metadata is missing required keys")
        case EngfMmdbTreeTooLarge: .corrupt("search tree exceeds file size")
        case EngfMmdbTooDeep: .corrupt("nesting too deep")
        case EngfMmdbTooLarge: .corrupt("record too large")
        case EngfMmdbTextPastEnd: .corrupt("string past end of file")
        case EngfMmdbBytesPastEnd: .corrupt("bytes past end of file")
        case EngfMmdbDoubleSize: .corrupt("bad double size")
        case EngfMmdbUnsignedSize: .corrupt("bad unsigned integer size")
        case EngfMmdbWideSize: .corrupt("bad uint128 size")
        case EngfMmdbSignedSize: .corrupt("bad int32 size")
        case EngfMmdbFloatSize: .corrupt("bad float size")
        case EngfMmdbKeyNotText: .corrupt("map key is not a string")
        case EngfMmdbUnknownType: .corrupt("unknown data type \(number)")
        default: .corrupt("read past end of file")
        }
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
}

private extension UnsafeRawBufferPointer {
    var bytes: UnsafePointer<UInt8>? { baseAddress?.assumingMemoryBound(to: UInt8.self) }
}
