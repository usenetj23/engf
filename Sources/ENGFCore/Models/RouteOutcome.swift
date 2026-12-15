import Foundation

public struct RouteOutcome: Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable, Hashable {
        case via
        case direct
        case blocked
        case unknown

        public init(from decoder: Decoder) throws {
            let raw = try decoder.singleValueContainer().decode(String.self)
            self = Kind(rawValue: raw) ?? .unknown
        }
    }

    public var kind: Kind
    public var target: String
    public var ruleID: UUID?

    public init(kind: Kind, target: String, ruleID: UUID? = nil) {
        self.kind = kind; self.target = target; self.ruleID = ruleID
    }

    public var text: String {
        switch kind {
        case .via: "via \(target)"
        case .direct: "direct, \(target) unavailable"
        case .blocked: "blocked, \(target) unavailable"
        case .unknown: "unknown route"
        }
    }

    public var explanation: String {
        switch kind {
        case .via: "Left the Mac via \(target)."
        case .direct: "Went directly because \(target) was unavailable."
        case .blocked: "Was blocked because \(target) was unavailable."
        case .unknown: "Routed in a way this version does not know."
        }
    }

    public static func suffix(_ outcome: RouteOutcome?) -> String { outcome.map { ", \($0.text)" } ?? "" }

    public init?(storedKind: String?, target: String?, ruleID: String?) {
        guard let storedKind, let target else { return nil }
        self.init(kind: Kind(rawValue: storedKind) ?? .unknown, target: target, ruleID: ruleID.flatMap(UUID.init(uuidString:)))
    }
}
