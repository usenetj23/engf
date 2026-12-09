import Foundation

public struct DetectionPolicy: Sendable, Codable, Hashable {
    public enum Block: String, Sendable, Codable, CaseIterable, Hashable {
        case none, day, forever
    }

    public var priority: AlertSeverity?
    public var block: Block
    public var notify: Bool
    public var webhook: Bool

    public init(priority: AlertSeverity? = nil, block: Block = .none, notify: Bool = false, webhook: Bool = false) {
        self.priority = priority; self.block = block; self.notify = notify; self.webhook = webhook
    }

    public static func blockTarget(_ entity: String) -> ServerMatcher? {
        if let address = IPAddress(entity) {
            return address.isLocalNetwork ? nil : CIDR(entity).map(ServerMatcher.cidr)
        }
        let name = DomainName.normalize(entity)
        guard DomainName.isValid(name), name.contains("."), !name.hasSuffix(".local"), name != "localhost.localdomain" else { return nil }
        return .host(name)
    }
}
