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
            let mine = local[kind] ?? DetectionPolicy()
            let policy = mine.compared(with: file[kind] ?? DetectionPolicy())?.stricter ?? mine
            if policy != DetectionPolicy() { result[kind] = policy }
        }
        return result
    }

    public func givesUp(_ new: DetectionPolicy) -> Bool { compared(with: new)?.givesUp ?? true }

    private func compared(with other: DetectionPolicy) -> (stricter: DetectionPolicy, givesUp: Bool)? {
        let severities: [AlertSeverity] = [.info, .warning, .critical], blocks: [Block] = [.none, .day, .forever]
        var answer = ControlLibrary.policies.ask { wire in
            for policy in [self, other] {
                wire.optional(policy.priority) { $0.number(UInt8(severities.firstIndex(of: $1) ?? severities.count)) }
                wire.number(UInt8(blocks.firstIndex(of: policy.block) ?? blocks.count))
                for flag in [policy.notify, policy.webhook, policy.capture] { wire.flag(flag) }
            }
        }
        guard let isSet = answer?.flag() else { return nil }
        let priority = isSet ? answer?.number(UInt8.self) : nil
        guard let block = answer?.number(UInt8.self), let notify = answer?.flag(), let webhook = answer?.flag(), let capture = answer?.flag(), let givesUp = answer?.flag(),
              blocks.indices.contains(Int(block)), priority.map({ severities.indices.contains(Int($0)) }) ?? !isSet else { return nil }
        return (DetectionPolicy(priority: priority.map { severities[Int($0)] }, block: blocks[Int(block)], notify: notify, webhook: webhook, capture: capture), givesUp)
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
