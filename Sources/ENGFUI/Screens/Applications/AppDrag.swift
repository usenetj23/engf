import Foundation

enum AppDrag {
    private static let prefix = "engf.app:"
    static func payload(_ appID: String) -> String { prefix + appID }
    static func ids(from payloads: [String]) -> [String] {
        payloads.filter { $0.hasPrefix(prefix) }.map { String($0.dropFirst(prefix.count)) }
    }
}
