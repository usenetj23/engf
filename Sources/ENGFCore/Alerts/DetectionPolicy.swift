import Foundation

public struct DetectionPolicy: Sendable, Codable, Hashable {
    public enum Block: String, Sendable, Codable, CaseIterable, Hashable {
        case none, day, forever
    }

    public var priority: AlertSeverity?
    public var block: Block
    public var notify: Bool
    public var webhook: Bool
    public var capture: Bool

    public init(priority: AlertSeverity? = nil, block: Block = .none, notify: Bool = false, webhook: Bool = false, capture: Bool = false) {
        self.priority = priority; self.block = block; self.notify = notify; self.webhook = webhook; self.capture = capture
    }

    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        priority = try c.decodeIfPresent(AlertSeverity.self, forKey: .priority)
        block = try c.decode(Block.self, forKey: .block)
        notify = try c.decode(Bool.self, forKey: .notify)
        webhook = try c.decode(Bool.self, forKey: .webhook)
        capture = try c.decodeIfPresent(Bool.self, forKey: .capture) ?? false
    }

    public static func stricter(local: [String: DetectionPolicy], file: [String: DetectionPolicy]) -> [String: DetectionPolicy] {
        var result: [String: DetectionPolicy] = [:]
        for kind in Set(local.keys).union(file.keys) {
            let a = local[kind] ?? DetectionPolicy(), b = file[kind] ?? DetectionPolicy()
            let priority: AlertSeverity? = if let x = a.priority, let y = b.priority { max(x, y) }
                else if b.priority == .critical { .critical } else if a.priority == .info { nil } else { a.priority }
            let block: Block = [a.block, b.block].contains(.forever) ? .forever : [a.block, b.block].contains(.day) ? .day : .none
            let policy = DetectionPolicy(priority: priority, block: block, notify: a.notify || b.notify, webhook: a.webhook || b.webhook, capture: a.capture || b.capture)
            if policy != DetectionPolicy() { result[kind] = policy }
        }
        return result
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
