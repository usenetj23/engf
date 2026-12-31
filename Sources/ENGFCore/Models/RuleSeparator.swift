import Foundation

public struct RuleSeparator: Codable, Hashable, Sendable, Identifiable {
    public var id: UUID
    public var name: String
    public var color: GroupColor
    public var members: Set<UUID>
    public var isCollapsed: Bool
    public var isBelow: Bool?

    public var groups: Set<UUID>?
    public var excluded: Set<UUID>?
    public var isOff: Bool?
    public var automatic: Automatic?
    public var scheduleID: UUID?
    public var keepsAtBottom: Bool?

    public enum Automatic: String, Codable, Sendable, CaseIterable {
        case temporary, unapproved

        public var title: String { rawValue.capitalized }

        public var dragID: UUID {
            UUID(uuidString: self == .temporary ? "00000000-0000-0000-0000-7e3b07a07e3b" : "00000000-0000-0000-0000-0aa707ed0aa7")!
        }
    }

    public init(id: UUID = UUID(), name: String, color: GroupColor, members: Set<UUID> = [], isCollapsed: Bool = false) {
        self.id = id; self.name = name; self.color = color; self.members = members; self.isCollapsed = isCollapsed
    }

    public var isAtBottom: Bool { isBelow == true }
    public var isActive: Bool { isOff != true }
    public var heldGroups: Set<UUID> { groups ?? [] }
}
