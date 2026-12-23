import Foundation

public struct RuleGroupSubscription: Sendable, Codable, Equatable, Identifiable {
    public struct Item: Sendable, Codable, Equatable {
        public var id: UUID
        public var condition: RuleCondition
        public var isAbsent: Bool?

        public init(id: UUID, condition: RuleCondition, isAbsent: Bool? = nil) {
            (self.id, self.condition, self.isAbsent) = (id, condition, isAbsent)
        }
    }

    public var groupID: UUID
    public var url: URL
    public var updatedAt: Date
    public var items: [Item]
    public var listID: UUID?
    public var contentCount: Int
    public var entryCount: Int
    public var listsPlainRules: Bool?
    public var id: UUID { groupID }

    public init(groupID: UUID, url: URL, updatedAt: Date, items: [Item] = [], listID: UUID? = nil, contentCount: Int = 0, entryCount: Int = 0) {
        (self.groupID, self.url, self.updatedAt, self.items) = (groupID, url, updatedAt, items)
        (self.listID, self.contentCount, self.entryCount) = (listID, contentCount, entryCount)
    }

    public func owns(_ rule: Rule, as item: Item) -> Bool {
        guard rule.id == item.id, rule.groupID == groupID else { return false }
        return rule == Rule(id: item.id, action: .deny, condition: item.condition, isEnabled: rule.isEnabled, createdAt: rule.createdAt,
                            modifiedAt: rule.modifiedAt, lastMatchedAt: rule.lastMatchedAt, matchCount: rule.matchCount,
                            groupID: groupID, sortOrder: rule.sortOrder)
    }
}

public struct RuleGroupCheck: Sendable, Codable, Equatable {
    public var version: Date
    public var checkedAt: Date
    public var validators: BlocklistDownload.Validators
    public var problem: String?
    public var isWaiting: Bool

    public init(version: Date, checkedAt: Date, validators: BlocklistDownload.Validators = .init(), problem: String? = nil, isWaiting: Bool = false) {
        (self.version, self.checkedAt, self.validators) = (version, checkedAt, validators)
        (self.problem, self.isWaiting) = (problem, isWaiting)
    }

    public func isDue(interval: TimeInterval?, now: Date) -> Bool {
        let wait = problem != nil && !isWaiting ? BlocklistDownload.retryInterval : interval ?? BlocklistDownload.refreshInterval
        return now.timeIntervalSince(checkedAt) >= wait || checkedAt > now
    }
}

public struct RuleGroupContent: Sendable, Equatable {
    public struct NotTaken: Sendable, Equatable {
        public var allow = 0, ask = 0, turnedOff = 0, tooBroad = 0, notUnderstood = 0
        public init() {}
        public var total: Int { allow + ask + turnedOff + tooBroad + notUnderstood }
    }

    public enum Failure: Error, Equatable, LocalizedError {
        case nothingToBlock, tooManyRules
        public var errorDescription: String? {
            switch self {
            case .nothingToBlock: "The file has no Deny rules eNGF can use."
            case .tooManyRules: "The file has more than \(RuleGroupContent.maxRules.formatted()) rules for single programs."
            }
        }
    }

    public static let maxRules = 5_000
    public static let maxPlainRules = 500
    public static let maxNameLength = 80
    static let shrinkMinimum = 10

    public var name: String
    public var conditions: [RuleCondition]
    public var entries: BlocklistEntries
    public var notTaken: NotTaken

    public var count: Int { conditions.count + entries.count }

    public init(_ file: RuleFileImport.Result) throws {
        var left = NotTaken()
        left.notUnderstood = file.skippedRules
        var seen = Set<RuleCondition>()
        conditions = file.rules.compactMap { rule in
            switch rule.action {
            case .deny: break
            case .allow: left.allow += 1; return nil
            case .ask: left.ask += 1; return nil
            case .pass: left.notUnderstood += 1; return nil
            }
            guard rule.isEnabled else { left.turnedOff += 1; return nil }
            guard !RuleGroupReach.isTooBroad(rule.condition) else { left.tooBroad += 1; return nil }
            guard RuleValidator.validate(rule).isEmpty else { left.notUnderstood += 1; return nil }
            return seen.insert(rule.condition).inserted ? rule.condition : nil
        }
        var known = Set<String>()
        var listed: [BlocklistEntry] = []
        for list in file.blocklists {
            guard list.isEnabled else { left.turnedOff += 1; continue }
            guard list.isWhole else { left.notUnderstood += 1; continue }
            for entry in list.entries {
                if RuleGroupReach.isTooBroad(entry) { left.tooBroad += 1 } else if known.insert(entry.value).inserted { listed.append(entry) }
            }
        }
        Self.dropExcessiveRanges(&conditions, &listed, &left)
        guard listed.count <= BlocklistParser.maxEntries else { throw BlocklistDownload.Failure.tooManyEntries }
        entries = BlocklistEntries(listed)
        notTaken = left
        let clean = String(String.UnicodeScalarView(file.group.name.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }))
        name = String(clean.prefix(Self.maxNameLength))
        guard count > 0 else { throw Failure.nothingToBlock }
        guard conditions.count(where: { Self.plainEntry($0) == nil }) <= Self.maxRules else { throw Failure.tooManyRules }
    }

    private static func dropExcessiveRanges(_ conditions: inout [RuleCondition], _ entries: inout [BlocklistEntry], _ left: inout NotTaken) {
        var ranges: [AppMatcher: [CIDR]] = [:]
        for condition in conditions {
            if case .cidr(let range) = condition.server, let program = RuleGroupReach.limitedProgram(condition) { ranges[program, default: []].append(range) }
        }
        ranges[.any, default: []] += entries.filter { $0.kind == .cidr }.compactMap { CIDR($0.value) }
        let excessive = Set(ranges.filter { RuleGroupReach.coverTooMuch($0.value) }.keys)
        guard !excessive.isEmpty else { return }
        let before = conditions.count + entries.count
        conditions.removeAll { condition in
            guard case .cidr = condition.server, let program = RuleGroupReach.limitedProgram(condition) else { return false }
            return excessive.contains(program)
        }
        if excessive.contains(.any) { entries.removeAll { $0.kind == .cidr } }
        left.tooBroad += before - conditions.count - entries.count
    }

    public func isShrunken(from previous: Int) -> Bool { previous >= Self.shrinkMinimum && count * 2 < previous }

    static func plainEntry(_ condition: RuleCondition) -> BlocklistEntry? {
        guard condition == RuleCondition(app: .any, server: condition.server, port: .any, transport: .any, direction: .outgoing) else { return nil }
        return switch condition.server {
        case .host(let name): BlocklistEntry(name)
        case .domain(let name): BlocklistEntry("*." + name)
        case .cidr(let range): BlocklistEntry(range.description)
        default: nil
        }
    }
}

public struct RuleGroupPlan: Sendable, Equatable {
    public var added: [Rule] = []
    public var removed: Set<UUID> = []
    public var moved: Set<UUID> = []
    public var listsPlainRules = false
    public var leftOut = 0
    public var items: [RuleGroupSubscription.Item] = []
    public var entries: BlocklistEntries

    public init(_ content: RuleGroupContent, for subscription: RuleGroupSubscription, rules: [Rule], listBlocks: Bool = true, placed: Set<UUID> = [],
                inOrder: Bool = false, now: Date) {
        let made = Set(subscription.items.map(\.id))
        let live = Dictionary(rules.lazy.filter { made.contains($0.id) }.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let known = Dictionary(subscription.items.map { ($0.condition, $0) }, uniquingKeysWith: { first, _ in first })
        let isApplied = { (item: RuleGroupSubscription.Item) in live[item.id].map { subscription.owns($0, as: item) && $0.isEnabled } ?? false }

        var wanted = content.conditions
        entries = content.entries
        let plain = Dictionary(wanted.compactMap { c in RuleGroupContent.plainEntry(c).map { (c, $0) } }, uniquingKeysWith: { first, _ in first })
        if subscription.listsPlainRules == true || !inOrder && plain.count > RuleGroupContent.maxPlainRules {
            listsPlainRules = true
            let moves = Set(plain.keys.filter { known[$0].map { listBlocks && !inOrder && !placed.contains($0.id) && isApplied($0) } ?? true })
            let listed = Set(entries.map(\.value))
            entries = BlocklistEntries(Array(entries) + wanted.filter(moves.contains).compactMap { plain[$0] }.filter { !listed.contains($0.value) })
            wanted.removeAll(where: moves.contains)
            moved = Set(moves.compactMap { known[$0]?.id })
        } else if inOrder {
            var room = max(0, RuleGroupContent.maxRules - wanted.count { plain[$0] == nil || known[$0] != nil })
            wanted = wanted.filter { condition in
                guard plain[condition] != nil, known[condition] == nil else { return true }
                guard room > 0 else { leftOut += 1; return false }
                room -= 1
                return true
            }
        }

        for condition in wanted {
            guard var item = known[condition] else {
                let rule = Rule(action: .deny, condition: condition, createdAt: now, groupID: subscription.groupID)
                added.append(rule)
                items.append(.init(id: rule.id, condition: condition))
                continue
            }
            if item.isAbsent == true, live[item.id] == nil {
                added.append(Rule(id: item.id, action: .deny, condition: condition, isEnabled: false, createdAt: now, groupID: subscription.groupID))
            }
            item.isAbsent = nil
            items.append(item)
        }
        let kept = Set(wanted)
        for var item in subscription.items where !kept.contains(item.condition) {
            if let rule = live[item.id], subscription.owns(rule, as: item) {
                removed.insert(rule.id)
                guard !rule.isEnabled else { continue }
                item.isAbsent = true
            }
            items.append(item)
        }
    }
}

public struct RuleGroupWrite: Sendable {
    public var deletedGroup: UUID?
    public var deletedLists: [UUID] = []
    public var profiles: [Profile] = []
    public var groups: [RuleGroup] = []
    public var added: [Rule] = []
    public var removed: [UUID] = []
    public var list: Blocklist?
    public var settings: [String: String] = [:]
    public init() {}
}

extension BlocklistDownload {
    public static func fetchRuleGroup(_ url: URL, validators: Validators? = nil) async throws -> (RuleGroupContent, Validators) {
        try await fetchRuleGroup(url, validators: validators, protocolClasses: nil)
    }

    static func fetchRuleGroup(_ url: URL, validators: Validators?, protocolClasses: [AnyClass]?) async throws -> (RuleGroupContent, Validators) {
        guard url.scheme?.lowercased() == "https" else { throw Failure.notHTTPS }
        let (data, received) = try await download(url, validators: validators, protocolClasses: protocolClasses)
        return (try readRuleGroup(data), received)
    }

    static func readRuleGroup(_ data: Data) throws -> RuleGroupContent {
        if startsWithWebPage(data) { throw Failure.webPage }
        if LuLuImport.looksLikeExport(data) { throw RuleFileImport.ImportError.unreadable }
        return try RuleGroupContent(RuleFileImport.parse(data))
    }
}
