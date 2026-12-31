import Foundation

extension RuleCondition {
    public var coversEveryOutgoingConnection: Bool {
        app == .any && server == .any && port == .any && transport == .any && direction != .incoming
            && interface == .any && geo == .any && via == nil && script == nil && owner == nil
            && whileInterface == nil && !verifiedOnly
    }
}
