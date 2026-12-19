import ENGFCore
import Foundation

struct AppBlock: Hashable {
    var isFirst: Bool
    var isLast = true
    var isShaded = false
    var isSingle = false
    var via: String?
    var key: String
    var hidden: Int?
    var hiddenIDs: [UUID]? = nil

    static func key(for rule: Rule) -> String {
        rule.isNamedForAnyApp ? "rule:\(rule.id.uuidString)" : key(for: rule.condition.app)
    }

    static func key(for matcher: AppMatcher) -> String {
        switch matcher {
        case .any: return "any"
        case .appleServices: return "apple-services"
        case .developer(let d): return "developer:\(d.teamID)"
        case .group(let id): return "group:\(id.uuidString)"
        case .tag(let tag): return "tag:\(tag)"
        case .app(let ref):
            if let bundleID = ref.bundleID, !bundleID.isEmpty { return "app:\(bundleID)" }
            guard let path = ref.path, !path.isEmpty else { return "name:\(ref.name)" }
            if let owner = owningApplication(path) { return "app:\(owner.bundleID)" }
            return "path:\(path)"
        }
    }

    private static let owners = FileAnswerCache<(bundleID: String, isMain: Bool)?>()

    private static func owningApplication(_ path: String) -> (bundleID: String, isMain: Bool)? {
        owners.answer(for: path) { AppIdentityResolver.owningApplication(executablePath: $0) }
    }

    static func via(for matcher: AppMatcher) -> String? {
        guard case .app(let ref) = matcher, let path = ref.path, !path.isEmpty,
              owningApplication(path)?.isMain == false else { return nil }
        return (path as NSString).lastPathComponent
    }
}

extension RuleRow {
    static func grouped(byApplication rows: [RuleRow], collapsed: Set<String> = [], keyPrefix: String = "",
                        order: [String] = [], split: [UUID: String] = [:]) -> [RuleRow] {
        let blocklists = rows.filter(\.isBlocklist)
        let blocks = Dictionary(grouping: rows.filter { !$0.isBlocklist }) { split[$0.id] ?? AppBlock.key(for: $0.rule) }
        let isSingleApp = { (row: RuleRow) in if case .app = row.rule.condition.app { true } else { false } }
        let ordered = blocks.sorted { a, b in
            let (i, j) = (order.firstIndex(of: a.key) ?? order.count, order.firstIndex(of: b.key) ?? order.count)
            if i != j { return i < j }
            let (x, y) = (a.value[0], b.value[0])
            if isSingleApp(x) != isSingleApp(y) { return !isSingleApp(x) }
            let names = x.appName.localizedCaseInsensitiveCompare(y.appName)
            return names == .orderedSame ? a.key < b.key : names == .orderedAscending
        }
        var blockCount = 0
        return blocklists + ordered.flatMap { block -> [RuleRow] in
            let (application, members) = block
            let key = keyPrefix + application
            let isSingle = members.count == 1
            if !isSingle { blockCount += 1 }
            let isShaded = !isSingle && !blockCount.isMultiple(of: 2)
            if !isSingle, collapsed.contains(key) { return [collapsedRow(members, key: key, isShaded: isShaded)] }
            return members.enumerated().map { index, row in
                var row = row
                row.group = AppBlock(isFirst: index == 0, isLast: index == members.count - 1, isShaded: isShaded,
                                     isSingle: isSingle, via: AppBlock.via(for: row.rule.condition.app), key: key)
                return row
            }
        }
    }

    static func collapsedRow(_ members: [RuleRow], key: String, isShaded: Bool) -> RuleRow {
        let first = members[0]
        let id = stableUUID(key)
        let rule = Rule(id: id, action: .allow, condition: RuleCondition(app: first.rule.condition.app), createdAt: .distantPast,
                        groupID: id)
        return RuleRow(rule: rule, groupName: "", groupColor: .gray, groupIsEnabled: true, appName: first.appName,
                       serverText: "", portText: "", lifetimeText: "", suggestion: nil,
                       group: AppBlock(isFirst: true, isShaded: isShaded, key: key, hidden: members.count,
                                       hiddenIDs: members.map(\.id)))
    }

    static func stableUUID(_ key: String) -> UUID {
        func fnv(_ seed: UInt64) -> String {
            String(format: "%016llx", key.utf8.reduce(seed) { ($0 ^ UInt64($1)) &* 0x100000001b3 })
        }
        let hex = Array(fnv(0xcbf29ce484222325) + fnv(0x84222325cbf29ce4))
        let parts = [0..<8, 8..<12, 12..<16, 16..<20, 20..<32].map { String(hex[$0]) }
        return UUID(uuidString: parts.joined(separator: "-"))!
    }
}
