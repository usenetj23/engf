import ENGFRust
import Foundation

public struct SyncComparison: Encodable {
    public struct Subscription: Encodable {
        public var groupID: UUID, listID: UUID?
        public init(groupID: UUID, listID: UUID?) { (self.groupID, self.listID) = (groupID, listID) }
    }

    public struct Here: Encodable {
        public var rules: [Rule]
        public var passing: [Rule] = []
        public var groups: [RuleGroup] = []
        public var appGroups: [AppGroup] = [], hostGroups: [HostGroup] = [], portGroups: [PortGroup] = []
        public var profiles: [Profile] = []
        public var listIDs: [UUID] = []
        public var subscriptions: [Subscription] = []
        public var deleted: [RulesArchive.Tombstone] = []

        public init(rules: [Rule]) { self.rules = rules }
    }

    private struct There: Encodable {
        var rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup], hostGroups: [HostGroup], portGroups: [PortGroup]
        var profiles: [Profile], deletedRules: [RulesArchive.Tombstone]
    }

    public struct Offer: Equatable, Sendable {
        public struct Longer: Equatable, Sendable {
            public var place: Int, added: [String]
        }

        public struct OfferedProfile: Equatable, Sendable {
            public var place: Int, isNew: Bool
            public var needsLook: Bool
            public var groups: Set<UUID>, lists: Set<UUID>
        }

        public var added: [Int], changed: [Int], deletions: [Int]
        public var appGroups: [Int], hostGroups: [Int], portGroups: [Int]
        public var blocked: [Longer], allowed: [Longer]
        public var profiles: [OfferedProfile]
    }

    private let now: Date
    private let here: String
    private let builtIn: [UUID]
    private let mine: Here
    private let theirs: There

    public init(_ mine: Here, theirs: RulesArchive, withProfiles: Bool, installation: String, now: Date) {
        (self.now, here, self.mine) = (now, installation, mine)
        builtIn = mine.rules.lazy.map(\.id).filter(BuiltInRules.isBuiltIn(ruleID:))
        self.theirs = There(rules: theirs.rules, groups: theirs.groups, appGroups: theirs.appGroups, hostGroups: theirs.hostGroups ?? [], portGroups: theirs.portGroups ?? [],
                            profiles: withProfiles ? theirs.profiles ?? [] : [], deletedRules: theirs.deletedRules ?? [])
    }

    public func offer() -> Offer? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        guard let question = try? encoder.encode(self),
              let answer = question.withUnsafeBytes({ engf_sync_offer($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }) else { return nil }
        var block = PcapBlock(answer)
        func places(_ block: inout PcapBlock) -> [Int] { block.list { $0.count() } }
        func longer(_ block: inout PcapBlock) -> [Offer.Longer] { block.list { Offer.Longer(place: $0.count(), added: $0.list { $0.text() }) } }
        func ids(_ block: inout PcapBlock) -> Set<UUID> { Set(block.list { $0.text() }.compactMap(UUID.init(uuidString:))) }
        return Offer(added: places(&block), changed: places(&block), deletions: places(&block), appGroups: places(&block), hostGroups: places(&block), portGroups: places(&block),
                     blocked: longer(&block), allowed: longer(&block),
                     profiles: block.list { .init(place: $0.count(), isNew: $0.flag(), needsLook: $0.flag(), groups: ids(&$0), lists: ids(&$0)) })
    }
}

extension SyncComparison.Offer.Longer {
    public func list(among lists: [HostGroup]) -> HostGroup {
        var list = lists[place]
        list.entries += added
        return list
    }
}
