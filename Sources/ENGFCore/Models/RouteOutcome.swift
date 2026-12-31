import Foundation

public struct RouteOutcome: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable, Hashable {
        case via
        case direct
        case blocked
        case refusedDirect
        case refusedBlocked
        case unknown

        public init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Kind(rawValue: raw) ?? .unknown
        }
    }

    public var kind: Kind
    public var isClosed: Bool { kind == .blocked || kind == .refusedBlocked }
    public var target: String
    public var ruleID: UUID?

    public init(kind: Kind, target: String, ruleID: UUID? = nil) {
        self.kind = kind; self.target = target; self.ruleID = ruleID
    }

    public var text: String {
        let target = shown(self.target)
        return switch kind {
        case .via: tr("via \(target)")
        case .direct: tr("direct, \(target) unavailable")
        case .blocked: tr("blocked, \(target) unavailable")
        case .refusedDirect: tr("direct, \(target) not allowed")
        case .refusedBlocked: tr("blocked, \(target) not allowed")
        case .unknown: tr("unknown route")
        }
    }

    public var explanation: String {
        let target = shown(self.target)
        return switch kind {
        case .via: tr("Left the Mac via \(target).")
        case .direct: tr("Went directly because \(target) was unavailable.")
        case .blocked: tr("Was blocked because \(target) was unavailable.")
        case .refusedDirect: tr("Went directly because the rules do not let it leave via \(target).")
        case .refusedBlocked: tr("Was blocked because the rules do not let it leave via \(target).")
        case .unknown: tr("Routed in a way this version does not know.")
        }
    }

    public static func suffix(_ outcome: RouteOutcome?) -> String { outcome.map { ", \($0.text)" } ?? "" }

    public init?(storedKind: String?, target: String?, ruleID: String?) {
        guard let storedKind, let target else { return nil }
        self.init(kind: Kind(rawValue: storedKind) ?? .unknown, target: target, ruleID: ruleID.flatMap(UUID.init(uuidString:)))
    }
}
