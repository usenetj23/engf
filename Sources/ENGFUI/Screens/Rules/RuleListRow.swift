import ENGFCore
import Foundation

nonisolated struct RuleRow: Identifiable {
    let rule: Rule
    let groupName: String
    let groupColor: GroupColor
    let groupIsEnabled: Bool
    let appName: String
    let serverText: String
    let portText: String
    var serverAddress: String? = nil
    let lifetimeText: String
    let suggestion: RuleSuggestionKind?
    var lifetimeSort: Date {
        switch rule.lifetime {
        case .until(let end): end
        case .untilQuit: .distantFuture.addingTimeInterval(-3)
        case .untilLogout: .distantFuture.addingTimeInterval(-2)
        case .untilRestart: .distantFuture.addingTimeInterval(-1)
        case .forever: .distantFuture
        }
    }
    var blocklist: Blocklist? = nil
    var group: AppBlock? = nil
    var separator: SeparatorHeader? = nil
    var position: Int? = nil
    var separatorID: UUID? = nil
    var separatorColor: GroupColor? = nil
    var isSuspended = false
    var isActive = false
    var isRecentlySeen = false

    var id: UUID {
        rule.id
    }
    var isBlocklist: Bool { blocklist != nil }
    var isCollapsed: Bool { group?.hidden != nil }
    var enabledSort: Int { rule.isEnabled ? 1 : 0 }
    var actionSort: String { rule.action.rawValue }
    var directionSort: String { rule.condition.direction.rawValue }
    var matchCount: Int { rule.matchCount }
    var addedSort: Date { rule.createdAt }
    var lastMatchedSort: Date { rule.lastMatchedAt ?? Date.distantPast }
    var isInert: Bool { !rule.isEnabled || !groupIsEnabled || isSuspended }

    private var namedApps: [AppRef] {
        var refs: [AppRef] = []
        if case .app(let ref) = rule.condition.app { refs.append(ref) }
        if let via = rule.condition.via { refs.append(via) }
        return refs
    }

    func matches(search query: String, in scope: RuleSearchScope = .all) -> Bool {
        let application = [appName] + namedApps.map(\.name)
        let folder = namedApps.compactMap(\.path)
        var bundleID = namedApps.compactMap(\.bundleID)
        if case .developer(let d) = rule.condition.app { bundleID.append(d.teamID) }
        let fields: [String] = switch scope {
        case .all:
            [rule.name, rule.notes, serverText, serverAddress ?? "", portText, groupName, lifetimeText, rule.condition.server.kindTitle,
             rule.action.title, suggestion?.tag ?? ""] + application + folder + bundleID
        case .application: application
        case .server: [serverText, serverAddress ?? ""]
        case .folder: folder
        case .bundleID: bundleID
        case .notes: [rule.notes]
        }
        return fields.contains { field in field.localizedCaseInsensitiveContains(query) }
    }
}

extension Rule {
    var isNamedForAnyApp: Bool {
        if case .any = condition.app { !name.trimmingCharacters(in: .whitespaces).isEmpty } else { false }
    }
}
