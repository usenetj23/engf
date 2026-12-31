import ENGFRust
import Foundation

public struct BlocklistEntries: Sendable, RandomAccessCollection, RangeReplaceableCollection, ExpressibleByArrayLiteral {
    public let texts: TextList?

    public init() { texts = nil }

    public init(arrayLiteral elements: BlocklistEntry...) { self.init(elements) }

    public init<S: Sequence>(_ elements: S) where S.Element == BlocklistEntry {
        if let same = elements as? BlocklistEntries { self = same; return }
        var builder = Builder(expecting: elements.underestimatedCount)
        for entry in elements { builder.add(entry) }
        self = builder.entries()
    }

    init(texts: TextList) { self.texts = texts.count == 0 ? nil : texts }

    struct Builder {
        private let texts = TextList()
        init(expecting count: Int = 0) { texts.reserve(count) }
        mutating func add(_ entry: BlocklistEntry) { texts.add(entry.value, kind: entry.kind.code) }
        consuming func entries() -> BlocklistEntries {
            texts.shrink()
            return BlocklistEntries(texts: texts)
        }
    }

    public var startIndex: Int { 0 }
    public var endIndex: Int { texts?.count ?? 0 }

    public subscript(_ index: Int) -> BlocklistEntry {
        guard let (text, kind) = texts?[index], let kind = BlocklistEntryKind(code: kind) else {
            preconditionFailure("Blocklist entry \(index) of \(count)")
        }
        return BlocklistEntry(stored: text, kind: kind)
    }

    public mutating func replaceSubrange<C: Collection>(_ range: Range<Int>, with new: C) where C.Element == BlocklistEntry {
        var all = Array(self)
        all.replaceSubrange(range, with: new)
        self = BlocklistEntries(all)
    }

    public func select(_ needle: String) -> [UInt32] { texts?.select(needle) ?? [] }

    public func differs(from other: BlocklistEntries) -> Bool {
        withHandles(other) { engf_names_differ($0, $1) }
    }

    func values(notIn other: BlocklistEntries) -> [String] {
        let only = TextList()
        withHandles(other) { mine, others in only.withHandle { engf_names_only_in(mine, others, $0) } }
        return (0..<only.count).compactMap { only[$0]?.text }
    }

    private func withHandles<T>(_ other: BlocklistEntries, _ body: (OpaquePointer?, OpaquePointer?) -> T) -> T {
        func second(_ mine: OpaquePointer?) -> T { other.texts.map { $0.withHandle { body(mine, $0) } } ?? body(mine, nil) }
        return texts.map { $0.withHandle { second($0) } } ?? second(nil)
    }

    func positions(of kind: BlocklistEntryKind) -> [UInt32] { texts?.positions(ofKind: kind.code) ?? [] }

    var kinds: [BlocklistEntryKind] {
        BlocklistEntryKind.allCases.compactMap { kind in positions(of: kind).first.map { (kind, $0) } }.sorted { $0.1 < $1.1 }.map(\.0)
    }
}

extension BlocklistEntries: Hashable {
    public static func == (a: Self, b: Self) -> Bool {
        switch (a.texts, b.texts) {
        case (nil, nil): true
        case (let a?, let b?): a.isEqual(to: b)
        default: false
        }
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(count)
        hasher.combine(first)
        hasher.combine(last)
    }
}

extension BlocklistEntries: Codable {
    public init(from decoder: Decoder) throws {
        var container = try decoder.unkeyedContainer()
        var builder = Builder(expecting: container.count ?? 0)
        while !container.isAtEnd { builder.add(try container.decode(BlocklistEntry.self)) }
        self = builder.entries()
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.unkeyedContainer()
        for entry in self { try container.encode(entry) }
    }
}

extension BlocklistEntryKind {
    var code: UInt8 {
        switch self { case .host: 0; case .domain: 1; case .ip: 2; case .cidr: 3; case .url: 4 }
    }

    public init?(code: UInt8) {
        guard let kind = Self.allCases.first(where: { $0.code == code }) else { return nil }
        self = kind
    }
}
