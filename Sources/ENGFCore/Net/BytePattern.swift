import ENGFRust
import Foundation

public struct BytePattern: Sendable, Codable, Hashable {
    public enum Direction: String, Sendable, Codable, CaseIterable, Hashable {
        case outbound
        case inbound

        public var title: String { self == .outbound ? tr("Sent") : tr("Received") }
    }

    public static let maximumPerObject = 8
    public static let maximumInConfiguration = 64
    public static let maximumBytes = 64
    public static let window = ProtocolIdentifier.maximumBytes
    static let maximumText = maximumBytes * 3

    public let hex: String
    public let offset: Int
    public let offsetEnd: Int?
    public let direction: Direction

    public struct Failure: Error, Sendable, Equatable, CustomStringConvertible {
        public let description: String
    }

    private init(hex: String, offset: Int, offsetEnd: Int?, direction: Direction) {
        self.hex = hex; self.offset = offset; self.offsetEnd = offsetEnd; self.direction = direction
    }

    public static func parse(hex text: String, offset: Int = 0, offsetEnd: Int? = nil, direction: Direction) throws -> BytePattern {
        guard text.utf8.count <= maximumText else { throw Failure(description: stored("The pattern is longer than \(maximumBytes) bytes")) }
        let digits = Array(text.unicodeScalars.filter { !CharacterSet.whitespaces.contains($0) })
        guard !digits.isEmpty else { throw Failure(description: stored("The pattern is empty")) }
        guard digits.count % 2 == 0 else { throw Failure(description: stored("The pattern needs two characters per byte")) }
        var tokens: [String] = []
        var hasConcreteByte = false
        for index in stride(from: 0, to: digits.count, by: 2) {
            let pair = String(String.UnicodeScalarView([digits[index], digits[index + 1]]))
            if pair == "??" {
                tokens.append("??")
            } else if pair.unicodeScalars.allSatisfy({ $0.isASCII && $0.properties.isASCIIHexDigit }) {
                tokens.append(pair.uppercased())
                hasConcreteByte = true
            } else {
                throw Failure(description: stored("“\(pair)” is not a hex byte or ??"))
            }
        }
        guard tokens.count <= maximumBytes else { throw Failure(description: stored("The pattern is longer than \(maximumBytes) bytes")) }
        guard hasConcreteByte else { throw Failure(description: stored("The pattern needs at least one byte that is not ??")) }
        let last = window - tokens.count
        guard offset >= 0, offset <= last else {
            throw Failure(description: stored("The offset must be between 0 and \(String(last)) for a pattern of \(tokens.count) bytes"))
        }
        if let end = offsetEnd, end < offset || end > last {
            throw Failure(description: stored("The end of the offset range must be between \(String(offset)) and \(String(last))"))
        }
        return BytePattern(hex: tokens.joined(separator: " "), offset: offset, offsetEnd: offsetEnd == offset ? nil : offsetEnd,
                           direction: direction)
    }

    public var problem: String? {
        do {
            let again = try Self.parse(hex: hex, offset: offset, offsetEnd: offsetEnd, direction: direction)
            return again == self ? nil : stored("The pattern is not in its canonical form")
        } catch { return "\(error)" }
    }

    private enum CodingKeys: String, CodingKey { case hex, offset, offsetEnd, direction }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        hex = String(try c.decode(String.self, forKey: .hex).prefix(Self.maximumText + 1))
        offset = try c.decodeIfPresent(Int.self, forKey: .offset) ?? 0
        offsetEnd = try c.decodeIfPresent(Int.self, forKey: .offsetEnd)
        direction = try c.decode(Direction.self, forKey: .direction)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(hex, forKey: .hex)
        if offset != 0 { try c.encode(offset, forKey: .offset) }
        try c.encodeIfPresent(offsetEnd, forKey: .offsetEnd)
        try c.encode(direction, forKey: .direction)
    }

    public var compiled: CompiledBytePattern? {
        guard problem == nil else { return nil }
        let tokens = hex.split(separator: " ")
        return CompiledBytePattern(bytes: tokens.map { UInt8($0, radix: 16) ?? 0 }, mask: tokens.map { $0 == "??" ? 0x00 : 0xFF },
                                   first: offset, last: offsetEnd ?? offset, direction: direction)
    }
}

public struct CompiledBytePattern: Sendable, Hashable {
    let bytes: [UInt8]
    let mask: [UInt8]
    let first: Int
    let last: Int
    public let direction: BytePattern.Direction

    public func matches(_ data: [UInt8]) -> Bool {
        data.withUnsafeBufferPointer { data in
            engf_inspect_occurs(bytes, mask, bytes.count, Int64(first), Int64(last), data.baseAddress, min(data.count, BytePattern.window))
        }
    }
}

public struct BytePatternObject: Sendable, Hashable {
    public let name: String
    public let patterns: [CompiledBytePattern]
    let shared: SharedPatterns

    public init(name: String, patterns: [CompiledBytePattern]) {
        self.name = String(name.prefix(InspectionEngine.maximumMessage)); self.patterns = patterns
        shared = SharedPatterns(patterns)
    }

    public static func == (one: Self, other: Self) -> Bool { one.name == other.name && one.patterns == other.patterns }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(name)
        hasher.combine(patterns)
    }

    public func matches(_ data: [UInt8], outbound: Bool) -> Bool {
        let direction: BytePattern.Direction = outbound ? .outbound : .inbound
        return patterns.contains { $0.direction == direction && $0.matches(data) }
    }
}

final class SharedPatterns: @unchecked Sendable {
    let handle = engf_inspection_patterns_new()

    init(_ patterns: [CompiledBytePattern]) {
        for pattern in patterns {
            engf_inspection_patterns_add(handle, pattern.direction == .outbound, pattern.bytes, pattern.mask, pattern.bytes.count,
                                         Int64(pattern.first), Int64(pattern.last))
        }
    }

    deinit { engf_inspection_patterns_free(handle) }
}
