import Foundation

public enum BuiltInRules {
    public static let groupIDs: Set<UUID> = [AppleServices.groupID, AppleServices.iCloudGroupID, LocalDiscovery.groupID]

    public static func factory(createdAt: Date) -> [Rule] {
        AppleServices.rules(createdAt: createdAt) + AppleServices.iCloudRules(createdAt: createdAt)
            + LocalDiscovery.rules(createdAt: createdAt)
    }

    private static let shipped: [UUID: Rule] = Dictionary(uniqueKeysWithValues: factory(createdAt: .distantPast).map { ($0.id, $0) })

    public static func isBuiltIn(ruleID: UUID) -> Bool { shipped[ruleID] != nil }
    public static func isBuiltIn(groupID: UUID) -> Bool { groupIDs.contains(groupID) }

    private static func keepingUserFields(of rule: Rule, on base: Rule) -> Rule {
        var result = base
        result.isEnabled = rule.isEnabled
        result.name = rule.name
        result.notes = rule.notes
        result.createdAt = rule.createdAt
        result.modifiedAt = rule.modifiedAt
        result.lastMatchedAt = rule.lastMatchedAt
        result.matchCount = rule.matchCount
        result.sortOrder = rule.sortOrder
        result.isUnapproved = rule.isUnapproved
        return result
    }

    public static func restored(_ rule: Rule) -> Rule? {
        shipped[rule.id].map { keepingUserFields(of: rule, on: $0) }
    }

    public static func isChanged(_ rule: Rule) -> Bool {
        guard let factory = restored(rule) else { return false }
        return factory != rule
    }

    public static func sameBehaviour(_ new: Rule, as old: Rule) -> Bool {
        keepingUserFields(of: new, on: old) == new
    }
}
