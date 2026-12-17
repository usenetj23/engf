import ENGFRust

public enum RowArrangement {
    public struct Flags: OptionSet, Sendable {
        public let rawValue: UInt32
        public init(rawValue: UInt32) { self.rawValue = rawValue }
        public static let connection = Flags(rawValue: 1)
        public static let denied = Flags(rawValue: 2)
        public static let wouldDeny = Flags(rawValue: 4)
        public static let live = Flags(rawValue: 8)
        public static let undecided = Flags(rawValue: 16)
        public static let city = Flags(rawValue: 32)
        public static let countryFlag = Flags(rawValue: 64)
    }

    public static let none = UInt32.max

    public typealias Row = EngfRow
    public typealias Group = EngfRowGroup

    public static func arrange(_ rows: [Row], groupCount: Int) -> (order: [UInt32], groups: [Group]) {
        var groups: [Group] = []
        let order = [UInt32](unsafeUninitializedCapacity: rows.count) { order, count in
            groups = [Group](unsafeUninitializedCapacity: groupCount) { groups, count in
                count = engf_rows_arrange(rows, rows.count, order.baseAddress, groups.baseAddress, groupCount)
            }
            count = groups.reduce(0) { $0 + Int($1.count) }
        }
        return (order, groups)
    }

    public static func number(ofCountry code: String) -> UInt32 {
        var bytes = code.utf8.makeIterator()
        return (0..<4).reduce(0) { number, _ in number << 8 | UInt32(bytes.next() ?? 0) }
    }

    public static func country(_ number: UInt32) -> String? {
        guard number != none else { return nil }
        let bytes = [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: number >> $0) }.filter { $0 != 0 }
        return String(bytes: bytes, encoding: .utf8)
    }
}
