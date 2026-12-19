import Foundation

extension KeyedDecodingContainer {
    func fill<T: Decodable>(_ value: inout T, _ key: Key) throws {
        if let stored = try decodeIfPresent(T.self, forKey: key) { value = stored }
    }

    func fillLeniently<T: Decodable>(_ value: inout T, _ key: Key) {
        if let stored = try? decodeIfPresent(T.self, forKey: key) { value = stored }
    }
}

struct KindKey: CodingKey {
    let stringValue: String
    var intValue: Int? { nil }
    init(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { nil }

    static let kind = KindKey(stringValue: "kind")
}

extension Decoder {
    func kindContainer() throws -> (kind: String, fields: KeyedDecodingContainer<KindKey>) {
        let c = try container(keyedBy: KindKey.self)
        return (try c.decode(String.self, forKey: .kind), c)
    }
}

extension KeyedDecodingContainer<KindKey> {
    func field<T: Decodable>(_ field: String, as type: T.Type = T.self) throws -> T {
        try decode(type, forKey: KindKey(stringValue: field))
    }

    func value<T: Decodable>(as type: T.Type = T.self) throws -> T { try field("value", as: type) }

    func unknownKind(_ kind: String, of what: String) -> DecodingError {
        DecodingError.dataCorruptedError(forKey: .kind, in: self, debugDescription: "Unknown \(what) \(kind)")
    }

    func invalid(_ what: String, field: String = "value") -> DecodingError {
        DecodingError.dataCorruptedError(forKey: KindKey(stringValue: field), in: self, debugDescription: "Invalid \(what)")
    }
}

protocol KindCoded: Encodable {
    var wire: (kind: String, field: String, value: (any Encodable)?) { get }
}

extension KindCoded {
    public func encode(to encoder: Encoder) throws {
        let (kind, field, value) = wire
        var c = encoder.container(keyedBy: KindKey.self)
        try c.encode(kind, forKey: .kind)
        if let value { try c.encode(value, forKey: KindKey(stringValue: field)) }
    }
}

extension Dictionary {
    init(keepingFirst pairs: some Sequence<(Key, Value)>) {
        self.init(pairs, uniquingKeysWith: { first, _ in first })
    }
}
