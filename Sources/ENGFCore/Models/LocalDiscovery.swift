import Foundation

public enum LocalDiscovery {
    public static let groupID = UUID(uuidString: "D15C0000-0000-4000-8000-000000000001")!
    public static let ruleID = UUID(uuidString: "D15C0000-0001-4000-8000-000000000001")!
    public static let groupName = "Local Network Discovery"
    public static let mdnsPort: UInt16 = 5353

    public static func group(sortOrder: Int) -> RuleGroup {
        RuleGroup(id: groupID, name: groupName, color: .gray, sortOrder: sortOrder)
    }

    public static func rules(createdAt: Date) -> [Rule] {
        let resolver = AppRef(name: "mDNSResponder", path: AppleServices.systemResolverPath, identifyBy: .path)
        var condition = RuleCondition(app: .app(resolver), server: .network(.localNetwork), port: .single(mdnsPort),
                                      transport: .udp, direction: .incoming)
        condition.verifiedOnly = true
        return [Rule(id: ruleID, action: .allow, condition: condition, createdAt: createdAt, groupID: groupID)]
    }
}
