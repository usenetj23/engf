import ENGFRust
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
        BlocklistDownload.isDue(checkedAt: checkedAt, interval: interval, hasFailed: problem != nil && !isWaiting, now: now)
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
            case .nothingToBlock: tr("The file has no Deny rules eNGF can use.")
            case .tooManyRules: tr("The file has more than \(RuleGroupContent.maxRules.formatted()) rules for single programs.")
            }
        }
    }

    public static let maxRules = 5_000
    public static let maxPlainRules = 500
    public static let maxNameLength = 80

    public var name: String
    public var conditions: [RuleCondition]
    public var entries: BlocklistEntries
    public var notTaken: NotTaken

    public var count: Int { conditions.count + entries.count }

    public init(_ file: RuleFileImport.Result) throws {
        var left = NotTaken()
        left.notUnderstood = file.skippedRules
        let denies = file.rules.filter { rule in
            switch rule.action {
            case .deny where rule.isEnabled: return true
            case .deny: left.turnedOff += 1
            case .allow: left.allow += 1
            case .ask: left.ask += 1
            case .pass: left.notUnderstood += 1
            }
            return false
        }
        var offered: [BlocklistEntry] = []
        for list in file.blocklists {
            guard list.isEnabled else { left.turnedOff += 1; continue }
            guard list.isWhole else { left.notUnderstood += 1; continue }
            offered += list.entries
        }
        let isValid = denies.map { RuleValidator.validate($0).isEmpty }
        let reach = RuleGroupReach(denies.map(\.condition), isValid: { isValid[$0] }, BlocklistEntries(offered))
        var seen = Set<RuleCondition>()
        conditions = []
        for (index, rule) in denies.enumerated() {
            guard reach.conditions[index] != .tooBroad else { left.tooBroad += 1; continue }
            guard isValid[index] else { left.notUnderstood += 1; continue }
            guard seen.insert(rule.condition).inserted else { continue }
            if reach.conditions[index] == .fine { conditions.append(rule.condition) } else { left.tooBroad += 1 }
        }
        var known = Set<String>()
        var listed: [BlocklistEntry] = []
        for (entry, verdict) in zip(offered, reach.entries) {
            guard verdict != .tooBroad else { left.tooBroad += 1; continue }
            guard known.insert(entry.value).inserted else { continue }
            if verdict == .fine { listed.append(entry) } else { left.tooBroad += 1 }
        }
        guard listed.count <= BlocklistParser.maxEntries else { throw BlocklistDownload.Failure.tooManyEntries }
        entries = BlocklistEntries(listed)
        notTaken = left
        let clean = String(String.UnicodeScalarView(file.group.name.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }))
        name = String(clean.prefix(Self.maxNameLength))
        guard count > 0 else { throw Failure.nothingToBlock }
        guard conditions.count(where: { Self.plainEntry($0) == nil }) <= Self.maxRules else { throw Failure.tooManyRules }
    }

    public func isShrunken(from previous: Int) -> Bool { BlocklistDownload.isShrunken(count, from: previous) }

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
        var numbers: [RuleCondition: UInt32] = [:]
        func number(_ condition: RuleCondition) -> UInt32 {
            if let known = numbers[condition] { return known }
            let next = UInt32(clamping: numbers.count)
            numbers[condition] = next
            return next
        }
        let plain = content.conditions.map(RuleGroupContent.plainEntry)
        let wanted = zip(content.conditions, plain).map { EngfPlanWanted(condition: number($0), is_plain: $1 != nil) }
        let before = subscription.items.map { item in
            let state: UInt8 = live[item.id].map { subscription.owns($0, as: item) ? ($0.isEnabled ? 3 : 2) : 1 } ?? 0
            return EngfPlanMade(condition: number(item.condition), state: state, is_absent: item.isAbsent == true, is_placed: placed.contains(item.id))
        }
        let facts: UInt8 = (subscription.listsPlainRules == true ? 1 : 0) | (listBlocks ? 2 : 0) | (inOrder ? 4 : 0)
        var fates = [UInt8](repeating: 0, count: wanted.count), ends = [UInt8](repeating: 0, count: before.count)
        listsPlainRules = engf_group_plan(wanted, wanted.count, before, before.count, facts, &fates, &ends)

        let known = Dictionary(subscription.items.map { ($0.condition, $0) }, uniquingKeysWith: { first, _ in first })
        var listed: [BlocklistEntry] = []
        for (place, condition) in content.conditions.enumerated() {
            switch fates[place] {
            case 1:
                let rule = Rule(action: .deny, condition: condition, createdAt: now, groupID: subscription.groupID)
                added.append(rule)
                items.append(.init(id: rule.id, condition: condition))
            case 3: if let entry = plain[place] { listed.append(entry) }
            case 4: leftOut += 1
            default:
                guard var item = known[condition] else { continue }
                if fates[place] == 2 {
                    added.append(Rule(id: item.id, action: .deny, condition: condition, isEnabled: false, createdAt: now, groupID: subscription.groupID))
                }
                item.isAbsent = nil
                items.append(item)
            }
        }
        entries = content.entries
        if !listed.isEmpty {
            let held = Set(entries.map(\.value))
            entries = BlocklistEntries(Array(entries) + listed.filter { !held.contains($0.value) })
        }
        for (place, item) in subscription.items.enumerated() where ends[place] != 0 {
            if ends[place] != 3 { removed.insert(item.id) }
            if ends[place] == 4 { moved.insert(item.id) }
            guard ends[place] == 2 || ends[place] == 3 else { continue }
            var item = item
            if ends[place] == 2 { item.isAbsent = true }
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
        return try RuleGroupContent(RuleFileImport.parse(data, takesLuLu: false))
    }
}
