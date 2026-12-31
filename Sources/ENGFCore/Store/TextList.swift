import ENGFRust
import Foundation

public final class TextList: @unchecked Sendable {
    private let names: OpaquePointer
    private static let textRoom = 256, usualLength = 24

    public init() { names = engf_names_new() }

    init(taking names: OpaquePointer) { self.names = names }

    init(written: [UInt8]) {
        names = engf_names_new()
        engf_names_fill(names, written, written.count)
    }

    func reserve(_ count: Int) { engf_names_reserve(names, count, count * Self.usualLength) }
    func shrink() { engf_names_shrink(names) }
    func add(_ text: String, kind: UInt8) {
        var text = text
        text.withUTF8 { engf_names_add(names, $0.baseAddress, $0.count, kind) }
    }

    func readBlocklist(_ text: UnsafeBufferPointer<UInt8>, maximum: Int, column: Int?) -> EngfBlocklistReport {
        engf_blocklist_read(text.baseAddress, text.count, max(0, maximum), Int64(column ?? -1), names)
    }

    func isEqual(to other: TextList) -> Bool { engf_names_equal(names, other.names) }

    func withHandle<T>(_ body: (OpaquePointer) -> T) -> T { withExtendedLifetime(self) { body(names) } }

    func positions(ofKind kind: UInt8) -> [UInt32] {
        let room = engf_names_of_kind(names, kind, nil, 0)
        return [UInt32](unsafeUninitializedCapacity: room) { buffer, filled in filled = min(room, engf_names_of_kind(names, kind, buffer.baseAddress, room)) }
    }

    public init<C: Collection>(_ items: C, text: (C.Element) -> String, kind: (C.Element) -> UInt8 = { _ in 0 }) {
        names = engf_names_new()
        reserve(items.count)
        for item in items { add(text(item), kind: kind(item)) }
    }

    deinit { engf_names_free(names) }

    public var count: Int { engf_names_count(names) }

    public subscript(_ index: Int) -> (text: String, kind: UInt8)? {
        guard index >= 0 else { return nil }
        var kind: UInt8 = 0
        func read(_ room: Int) -> (needed: Int, bytes: [UInt8]) {
            var needed = 0
            let bytes = [UInt8](unsafeUninitializedCapacity: room) { buffer, filled in
                needed = Int(engf_names_get(names, index, &kind, buffer.baseAddress, room))
                filled = max(0, min(needed, room))
            }
            return (needed, bytes)
        }
        var (needed, bytes) = read(Self.textRoom)
        if needed > bytes.count { (needed, bytes) = read(needed) }
        return needed < 0 ? nil : (String(decoding: bytes, as: UTF8.self), kind)
    }

    public func select(_ needle: String) -> [UInt32] {
        var needle = needle
        let room = count
        return needle.withUTF8 { needle in
            [UInt32](unsafeUninitializedCapacity: room) { buffer, filled in
                filled = min(room, engf_names_select(names, needle.baseAddress, needle.count, buffer.baseAddress, room))
            }
        }
    }
}
