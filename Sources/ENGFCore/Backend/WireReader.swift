import Foundation

struct WireReader {
    private var rest: ArraySlice<UInt8>

    init(_ bytes: [UInt8]) { rest = bytes[...] }

    private mutating func take(_ count: Int) -> ArraySlice<UInt8>? {
        guard count >= 0, count <= rest.count else { return nil }
        defer { rest = rest.dropFirst(count) }
        return rest.prefix(count)
    }

    mutating func number<N: FixedWidthInteger>(_: N.Type = N.self) -> N? {
        take(MemoryLayout<N>.size)?.withUnsafeBytes { N(littleEndian: $0.loadUnaligned(as: N.self)) }
    }

    var isAtEnd: Bool { rest.isEmpty }

    mutating func flag() -> Bool? { number(UInt8.self).map { $0 != 0 } }
    mutating func real() -> Double? { number(UInt64.self).map(Double.init(bitPattern:)) }
    mutating func id() -> UUID? {
        take(16).map { bytes in bytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) } }
    }
    private mutating func counted() -> ArraySlice<UInt8>? { number(UInt32.self).flatMap { take(Int($0)) } }
    mutating func raw() -> [UInt8]? { counted().map(Array.init) }
    mutating func text() -> String? { counted().map { String(decoding: $0, as: UTF8.self) } }
    mutating func optionalText() -> String?? { flag().flatMap { $0 ? text().map(Optional.some) : .some(nil) } }

    mutating func list<T>(_ read: (inout WireReader) -> T?) -> [T]? {
        guard let count = number(UInt32.self) else { return nil }
        var items: [T] = []
        for _ in 0..<count {
            guard let item = read(&self) else { return nil }
            items.append(item)
        }
        return items
    }

    static func texts(_ bytes: [UInt8]) -> [String] {
        var reader = WireReader(bytes)
        return reader.list { $0.text() } ?? []
    }

    static func filled(room: Int = 1024, _ write: (UnsafeMutablePointer<UInt8>?, Int) -> Int) -> [UInt8] {
        var room = room
        while true {
            var needed = 0
            let bytes = [UInt8](unsafeUninitializedCapacity: room) { buffer, count in
                needed = write(buffer.baseAddress, room)
                count = needed <= room ? needed : 0
            }
            if needed <= room { return bytes }
            room = needed
        }
    }
}

extension RuleWire {
    func read<R>(_ body: (UnsafePointer<UInt8>?, Int) -> R) -> R { bytes.withUnsafeBufferPointer { body($0.baseAddress, $0.count) } }

    static func written(_ write: (inout RuleWire) -> Void) -> RuleWire {
        var wire = RuleWire()
        write(&wire)
        return wire
    }

    mutating func real(_ value: Double) { number(value.bitPattern) }

    mutating func exactText(_ value: String) { raw(value.utf8) }
    mutating func optionalExactText(_ value: String?) { optional(value) { $0.exactText($1) } }
}
