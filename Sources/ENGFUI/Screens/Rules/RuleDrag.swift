import Foundation

enum RuleDrag {
    private static let prefix = "engf.rule:"
    static func payload(_ id: UUID) -> String { payload([id]) }
    static func payload(_ ids: [UUID]) -> String { prefix + ids.map(\.uuidString).joined(separator: ",") }
    static func ids(from dropped: [String]) -> [UUID] {
        dropped.filter { $0.hasPrefix(prefix) }.flatMap { $0.dropFirst(prefix.count).split(separator: ",").compactMap { UUID(uuidString: String($0)) } }
    }
    static func isBlock(_ payloads: [String]) -> Bool { payloads.contains { $0.hasPrefix(prefix) && $0.contains(",") } }
}
