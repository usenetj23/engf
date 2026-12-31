import Foundation
@testable import ENGFCore


extension RuleEngine {
    static func referencePrecedenceOrder(rules: [Rule], blocklists: [Blocklist]) -> [UUID] {
        let passing = rules.filter { $0.action == .pass }.map(\.id)
        let sorted = rules.filter { $0.action != .pass }.sorted(by: beats)
        let lists = sorted.firstIndex { standing($0) == 0 && $0.condition.specificity.serverRank == 0 } ?? sorted.endIndex
        return passing + sorted[..<lists].map(\.id) + blocklists.map(\.id) + sorted[lists...].map(\.id)
    }

    private static func standing(_ rule: Rule) -> Int { rule.isManaged ? 2 : rule.isPriority ? 1 : 0 }

    private static func needsAllow(_ rule: Rule) -> Bool { rule.blocksUnlessAllowed == true }

    private static func beats(_ a: Rule, _ b: Rule) -> Bool {
        if standing(a) != standing(b) { return standing(a) > standing(b) }
        let (ours, theirs) = (a.condition.specificity, b.condition.specificity)
        if ours != theirs { return ours > theirs }
        if a.action != b.action { return a.action.strictness > b.action.strictness }
        if a.action == .ask, needsAllow(a) != needsAllow(b) { return needsAllow(a) }
        if a.createdAt != b.createdAt { return a.createdAt > b.createdAt }
        return a.id.uuidString > b.id.uuidString
    }
}

struct ReferenceRuleList {
    let rules: [Rule], appGroups: [AppGroup]

    func naming(_ app: AppIdentity) -> [Rule] {
        rules.filter { rule in
            switch rule.condition.app {
            case .any: false
            case .app(let ref): ref.matches(app)
            case .group(let id): appGroups.first { $0.id == id }?.contains(app) ?? false
            case .tag(let tag): appGroups.contains { $0.tags.contains(tag) && $0.contains(app) }
            case .appleServices: AppleServices.contains(app)
            case .developer(let developer): developer.matches(app)
            }
        }
    }

    func reaching(_ app: AppIdentity) -> [Rule] {
        let own = Set(naming(app).map(\.id))
        let affecting = rules.filter { rule in
            guard rule.action != .pass else { return false }
            if case .any = rule.condition.app { return true }
            if own.contains(rule.id) { return true }
            guard rule.coversHelpers == true, case .app(let ref) = rule.condition.app else { return false }
            return ref.contains(toolIn: app)
        }
        let position = Dictionary(RuleEngine.referencePrecedenceOrder(rules: affecting, blocklists: []).enumerated().map { ($1, $0) }, uniquingKeysWith: { first, _ in first })
        return affecting.sorted { position[$0.id] ?? .max < position[$1.id] ?? .max }
    }
}
