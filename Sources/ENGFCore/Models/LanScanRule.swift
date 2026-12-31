import Foundation

public enum LanScanRule {
    public static let groupID = UUID(uuidString: "5CA40000-0000-4000-8000-000000000001")!
    public static let outgoingID = UUID(uuidString: "5CA40000-0001-4000-8000-000000000001")!
    public static let repliesID = UUID(uuidString: "5CA40000-0001-4000-8000-000000000002")!
    public static let groupName = stored("LAN Scan")

    public static func rules(app: AppRef, createdAt: Date) -> [Rule] {
        let outgoing = RuleCondition(app: .app(app), server: .network(.localNetwork), port: .any, transport: .any, direction: .outgoing)
        let replies = RuleCondition(app: .app(app), server: .network(.localNetwork), port: .any, transport: .udp, direction: .incoming)
        return [Rule(id: outgoingID, action: .allow, condition: outgoing, createdAt: createdAt, groupID: groupID),
                Rule(id: repliesID, action: .allow, condition: replies, createdAt: createdAt, groupID: groupID)]
    }
}
