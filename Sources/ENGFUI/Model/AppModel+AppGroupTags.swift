import Foundation
import ENGFCore

extension AppModel {
    public var appTags: [String] {
        Array(Set(appGroups.flatMap(\.tags))).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }

    public func appGroups(tagged tag: String) -> [AppGroup] {
        let tag = AppGroup.normalizedTag(tag)
        return appGroups.filter { $0.tags.contains(tag) }
    }

    public func setAppGroup(_ id: UUID, category: String, tags: [String]) {
        guard var group = appGroups.first(where: { $0.id == id }) else { return }
        group.category = category.trimmingCharacters(in: .whitespacesAndNewlines)
        group.tags = AppGroup.normalizedTags(tags)
        guard group != appGroups.first(where: { $0.id == id }) else { return }
        updateAppGroup(group)
    }

    public func rules(targetingTag tag: String) -> [Rule] {
        let tag = AppGroup.normalizedTag(tag)
        return rules.filter { $0.condition.app == .tag(tag) }
    }
}
