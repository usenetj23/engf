import ENGFRust
import Foundation

public final class LiveSetup {
    public enum Kind: UInt8, CaseIterable, Sendable {
        case schedules, portGroups, appGroups, hostGroups, rules, groups, profiles, separators

        fileprivate var name: String {
            switch self {
            case .schedules: "schedules"; case .portGroups: "portGroups"; case .appGroups: "appGroups"; case .hostGroups: "hostGroups"
            case .rules: "rules"; case .groups: "groups"; case .profiles: "profiles"; case .separators: "separators"
            }
        }
    }

    public struct Uses {
        public let rules: Int, profiles: Int
        public init(rules: Int, profiles: Int = 0) { self.rules = rules; self.profiles = profiles }
    }

    public struct Command: Encodable {
        fileprivate enum Key: String, CodingKey {
            case `do`, kind, item, items, id, rules, profiles, takesRules
            case ids, isListed, isOn, isOwn, moves, `as`, gone, order, unusable
            case joins, above, below, to, covers, by, from, of, like, places, before, section, isApart, running
        }

        fileprivate typealias Fields = KeyedEncodingContainer<Key>
        private let write: (inout Fields) throws -> Void

        private init(_ name: String, _ kind: Kind, _ rest: @escaping (inout Fields) throws -> Void = { _ in }) { self.init(name, of: kind.name, rest) }

        private init(_ name: String, of kind: String, _ rest: @escaping (inout Fields) throws -> Void) {
            write = { try $0.encode(name, forKey: .do); try $0.encode(kind, forKey: .kind); try rest(&$0) }
        }

        public func encode(to encoder: Encoder) throws {
            var fields = encoder.container(keyedBy: Key.self)
            try write(&fields)
        }

        private static func put(_ uses: Uses, _ fields: inout Fields) throws {
            try fields.encode(uses.rules, forKey: .rules); try fields.encode(uses.profiles, forKey: .profiles)
        }

        public static func add<Item: LiveSetupItem>(_ item: Item, _ uses: Uses) -> Command {
            Command("add", Item.kind) { try $0.encode(item, forKey: .item); try put(uses, &$0) }
        }

        public static func addMissing<Item: LiveSetupItem>(_ items: [Item], _ uses: (UUID) -> Uses) -> Command {
            let counted = items.map { ($0, uses($0.id)) }
            return Command("addMissing", Item.kind) { fields in
                var list = fields.nestedUnkeyedContainer(forKey: .items)
                for (item, uses) in counted {
                    var entry = list.nestedContainer(keyedBy: Key.self)
                    try entry.encode(item, forKey: .item); try put(uses, &entry)
                }
            }
        }

        public static func change<Item: LiveSetupItem>(_ item: Item) -> Command {
            Command("change", Item.kind) { try $0.encode(item, forKey: .item) }
        }

        public static func delete(_ kind: Kind, _ id: UUID, _ uses: Uses, takesRules: Bool = false) -> Command {
            Command("delete", kind) { try $0.encode(id, forKey: .id); try $0.encode(takesRules, forKey: .takesRules); try put(uses, &$0) }
        }

        public static func replace<Item: LiveSetupItem>(_ items: [Item]) -> Command {
            Command("replace", Item.kind) { try $0.encode(items, forKey: .items) }
        }


        public static func addRule(_ rule: Rule, isOnlyListed: Bool = false) -> Command {
            Command("add", .rules) { try $0.encode(rule, forKey: .item); try $0.encode(isOnlyListed, forKey: .isListed) }
        }

        public static func bringRules(_ rules: [Rule], gone: Set<UUID> = []) -> Command {
            Command("bring", .rules) { try $0.encode(rules, forKey: .items); try $0.encode(gone, forKey: .gone) }
        }

        public static func changeRules(_ rules: [Rule], unusable: Set<UUID> = []) -> Command {
            Command("change", .rules) { try $0.encode(rules, forKey: .items); try $0.encode(unusable, forKey: .unusable) }
        }

        public static func switchRules(_ ids: [UUID], on isOn: Bool, isOwn: Bool) -> Command {
            Command("switch", .rules) { try $0.encode(ids, forKey: .ids); try $0.encode(isOn, forKey: .isOn); try $0.encode(isOwn, forKey: .isOwn) }
        }

        public static func approveRules(_ ids: [UUID], moves: Bool) -> Command {
            Command("approve", .rules) { try $0.encode(ids, forKey: .ids); try $0.encode(moves, forKey: .moves) }
        }

        public static func takeBackRules(_ earlier: [Rule], off: [UUID]) -> Command {
            Command("takeBack", .rules) { try $0.encode(earlier, forKey: .items); try $0.encode(off, forKey: .ids) }
        }

        public static func deleteRules(_ ids: [UUID]) -> Command { Command("delete", .rules) { try $0.encode(ids, forKey: .ids) } }

        public static func copyRule(_ id: UUID, as new: UUID) -> Command {
            Command("copy", .rules) { try $0.encode(id, forKey: .id); try $0.encode(new, forKey: .as) }
        }

        public static func put<Item: LiveSetupItem>(_ items: [Item], gone: [UUID], order: [UUID]?, joins: Bool = false) -> Command {
            Command("put", Item.kind) {
                try $0.encode(items, forKey: .items); try $0.encode(gone, forKey: .gone); try $0.encodeIfPresent(order, forKey: .order)
                if joins { try $0.encode(true, forKey: .joins) }
            }
        }


        public static func add(new item: RuleSeparator) -> Command { Command("add", .separators) { try $0.encode(item, forKey: .item) } }

        public static func delete(_ kind: Kind, _ id: UUID) -> Command { Command("delete", kind) { try $0.encode(id, forKey: .id) } }

        public static func arrangeSections(above: [UUID], below: [UUID]) -> Command {
            Command("arrange", .separators) { try $0.encode(above, forKey: .above); try $0.encode(below, forKey: .below) }
        }

        public static func collapseSections(_ isCollapsed: Bool) -> Command { Command("collapse", .separators) { try $0.encode(isCollapsed, forKey: .isOn) } }

        public static func assign(_ ids: [UUID], to section: UUID?) -> Command {
            Command("assign", .separators) { try $0.encode(ids, forKey: .ids); try $0.encodeIfPresent(section, forKey: .to) }
        }

        public static func assignGroups(_ ids: [UUID], to section: UUID?) -> Command {
            Command("assignGroups", .separators) { try $0.encode(ids, forKey: .ids); try $0.encodeIfPresent(section, forKey: .to) }
        }


        private static func order(_ name: String, _ rest: @escaping (inout Fields) throws -> Void = { _ in }) -> Command { Command(name, of: "order", rest) }

        private static func put(_ covers: Covers, _ fields: inout Fields) throws {
            var list = fields.nestedUnkeyedContainer(forKey: .covers)
            for (id, by) in covers {
                var one = list.nestedContainer(keyedBy: Key.self)
                try one.encode(id, forKey: .id); try one.encode(by, forKey: .by)
            }
        }

        public static func putOrder(_ ids: [UUID]?) -> Command { order("put") { try $0.encodeIfPresent(ids, forKey: .ids) } }

        public static func putPlaces(_ places: [UUID: UUID]) -> Command { order("putPlaces") { try $0.encode(places.flatMap { [$0, $1] }, forKey: .places) } }

        public static func reconcile(anew: Set<UUID> = [], _ covers: Covers) -> Command {
            order(anew.isEmpty ? "reconcile" : "replace") { try $0.encode(anew, forKey: .ids); try put(covers, &$0) }
        }

        public static func startOrder(from order: [UUID], _ covers: Covers) -> Command {
            Self.order("start") { try $0.encode(order, forKey: .from); try put(covers, &$0) }
        }

        public static var stopOrder: Command { order("stop") }

        public static func move(_ ids: [UUID], before target: UUID?, section: UUID?) -> Command {
            order("move") { try $0.encode(ids, forKey: .ids); try $0.encodeIfPresent(target, forKey: .before); try $0.encodeIfPresent(section, forKey: .section) }
        }

        public static func moveSection(_ id: UUID, before target: UUID?) -> Command {
            order("moveSection") { try $0.encode(id, forKey: .id); try $0.encodeIfPresent(target, forKey: .before) }
        }

        public static func placeOnTop(_ id: UUID) -> Command { order("top") { try $0.encode(id, forKey: .id) } }

        public static func arrange(_ ids: Set<UUID>, like wanted: [UUID], isApart: Bool = false) -> Command {
            order("arrange") { try $0.encode(ids, forKey: .ids); try $0.encode(wanted, forKey: .like); try $0.encode(isApart, forKey: .isApart) }
        }

        public static func step(isRedo: Bool, running: [UUID]) -> Command {
            Command(isRedo ? "redo" : "undo", of: "history") { try $0.encode(running, forKey: .running) }
        }

        fileprivate static func restored(_ order: [UUID], _ covers: Covers) -> Command {
            Self.order("restored") { try $0.encode(order, forKey: .from); try put(covers, &$0) }
        }

        fileprivate static func keep(_ former: [UUID], in order: [UUID]) -> Command {
            Self.order("keep") { try $0.encode(former, forKey: .of); try $0.encode(order, forKey: .ids) }
        }
    }

    public enum Refusal: String, Decodable, Sendable {
        case unreadable, missing, present, newer, inUse, tooMany, tooLong, invalid
    }

    public enum Answer {
        case done(Changes, reachesFilter: Bool, left: [Left])
        case refused(Refusal, command: Int?, item: Int?)
        case declined
        case outdated
    }

    public typealias Covers = [UUID: [UUID]]

    public struct Reading: Encodable {
        let lists: [UUID], held: Set<UUID>
        public init(lists: [UUID], held: Set<UUID>) { self.lists = lists; self.held = held }
    }

    public struct Layout: Decodable, Sendable {
        public struct Order: Decodable, Sendable { public let ids: [UUID]? }
        public let order: Order?
        public let places: [UUID: UUID]?

        private enum Key: CodingKey { case order, places }

        public init(from decoder: Decoder) throws {
            let fields = try decoder.container(keyedBy: Key.self)
            order = try fields.decodeIfPresent(Order.self, forKey: .order)
            places = try fields.decodeIfPresent([UUID].self, forKey: .places).map { list in
                Dictionary(stride(from: 0, to: list.count - 1, by: 2).map { (list[$0], list[$0 + 1]) }, uniquingKeysWith: { $1 })
            }
        }
    }

    public struct Left: Decodable, Sendable {
        public enum Why: String, Decodable, Sendable { case builtIn, invalid, present }
        public let id: UUID, why: Why
    }

    public struct Changes: Decodable {
        public private(set) var schedules: ListChange<Schedule>?
        public private(set) var portGroups: ListChange<PortGroup>?
        public private(set) var appGroups: ListChange<AppGroup>?
        public private(set) var hostGroups: ListChange<HostGroup>?
        public private(set) var rules: ListChange<Rule>?
        public private(set) var groups: ListChange<RuleGroup>?
        public private(set) var profiles: ListChange<Profile>?
        public private(set) var separators: ListChange<RuleSeparator>?
        public fileprivate(set) var layout: Layout?

        fileprivate init() {}

        public var kinds: Set<Kind> {
            var kinds = Set<Kind>()
            if schedules != nil { kinds.insert(.schedules) }
            if portGroups != nil { kinds.insert(.portGroups) }
            if appGroups != nil { kinds.insert(.appGroups) }
            if hostGroups != nil { kinds.insert(.hostGroups) }
            if rules != nil { kinds.insert(.rules) }
            if groups != nil { kinds.insert(.groups) }
            if profiles != nil { kinds.insert(.profiles) }
            if separators != nil { kinds.insert(.separators) }
            return kinds
        }

        public init(from decoder: Decoder) throws {
            var list = try decoder.unkeyedContainer()
            while !list.isAtEnd {
                let one = try list.superDecoder()
                switch try one.container(keyedBy: Command.Key.self).decode(String.self, forKey: .kind) {
                case Kind.schedules.name: schedules = try ListChange(from: one)
                case Kind.portGroups.name: portGroups = try ListChange(from: one)
                case Kind.appGroups.name: appGroups = try ListChange(from: one)
                case Kind.hostGroups.name: hostGroups = try ListChange(from: one)
                case Kind.rules.name: rules = try ListChange(from: one)
                case Kind.groups.name: groups = try ListChange(from: one)
                case Kind.profiles.name: profiles = try ListChange(from: one)
                case Kind.separators.name: separators = try ListChange(from: one)
                case let other: throw DecodingError.dataCorrupted(.init(codingPath: one.codingPath, debugDescription: "unknown kind \(other)"))
                }
            }
        }
    }

    public struct Unwritten: Sendable {
        public struct Item: Decodable, Sendable { public let id: UUID, text: String }
        public fileprivate(set) var appGroups: [Item] = []
        public fileprivate(set) var deletedAppGroups: [UUID] = []
        public fileprivate(set) var settings: [Kind: String] = [:]
        public let revision: Int64
    }

    public enum Loading: UInt8 {
        case done, unreadable
        case waiting
    }

    private let setup = engf_live_setup_new()

    public init() {
        let shipped = [UUID](BuiltInRules.factory(createdAt: .distantPast).map(\.id))
        Self.bytes(of: shipped).withUnsafeBufferPointer { engf_live_setup_set_built_in(setup, $0.baseAddress, shipped.count) }
    }

    deinit { engf_live_setup_free(setup) }

    public func load(_ kind: Kind, _ saved: Data, now: Date = Date()) -> Loading {
        let code = [UInt8](saved).withUnsafeBufferPointer { engf_live_setup_load(setup, kind.rawValue, $0.baseAddress, $0.count, now.timeIntervalSinceReferenceDate) }
        return Loading(rawValue: code) ?? .unreadable
    }

    public func run(_ commands: [Command], now: Date = Date(), isShown: Bool = false, reading: Reading? = nil, mayLoosen: () -> Bool) throws -> Answer {
        var reply = try send(commands, now: now, isShown: isShown, reading: reading, permitted: nil)
        if reply.result == .question {
            guard mayLoosen() else { return .declined }
            reply = try send(commands, now: now, isShown: isShown, reading: reading, permitted: reply.permit)
        }
        switch reply.result {
        case .done:
            var changes = reply.changes ?? Changes()
            changes.layout = reply.layout
            return .done(changes, reachesFilter: reply.push == true, left: reply.left ?? [])
        case .refused: return .refused(reply.why ?? .unreadable, command: reply.at, item: reply.item)
        case .question: return .outdated
        }
    }

    public func unwritten() throws -> Unwritten? {
        let reply: Waiting = try answer(engf_live_setup_unwritten(setup))
        guard !reply.write.isEmpty else { return nil }
        return try reply.write.reduce(into: Unwritten(revision: reply.revision)) { unwritten, write in
            switch (write.kind, write.text, write.items, write.gone) {
            case (Kind.schedules.name, let text?, nil, nil): unwritten.settings[.schedules] = text
            case (Kind.portGroups.name, let text?, nil, nil): unwritten.settings[.portGroups] = text
            case (Kind.hostGroups.name, let text?, nil, nil): unwritten.settings[.hostGroups] = text
            case (Kind.appGroups.name, nil, let items?, let gone?): (unwritten.appGroups, unwritten.deletedAppGroups) = (items, gone)
            default: throw DecodingError.dataCorrupted(.init(codingPath: [], debugDescription: "nowhere to save \(write.kind)"))
            }
        }
    }


    public enum Wanted {
        case start(from: [UUID], Covers)
        case restored([UUID], Covers)
        case keep(former: [UUID], in: [UUID])
    }

    public func ordered(_ wanted: Wanted, reading: Reading) throws -> [UUID] {
        struct Block: Encodable {
            let command: Command, reading: Reading
            enum Key: CodingKey { case reading }
            func encode(to encoder: Encoder) throws {
                try command.encode(to: encoder)
                var fields = encoder.container(keyedBy: Key.self)
                try fields.encode(reading, forKey: .reading)
            }
        }
        struct Ordered: Decodable { let ids: [UUID] }
        let command: Command = switch wanted {
        case .start(let order, let covers): .startOrder(from: order, covers)
        case .restored(let order, let covers): .restored(order, covers)
        case .keep(let former, let order): .keep(former, in: order)
        }
        let bytes = [UInt8](try JSONEncoder().encode(Block(command: command, reading: reading)))
        let found: Ordered = try answer(bytes.withUnsafeBufferPointer { engf_live_setup_ordered(setup, $0.baseAddress, $0.count) })
        return found.ids
    }


    public enum HistoryNote: String, Encodable, Sendable {
        case observe
        case absorb
        case hold, note
        case forget
    }

    public struct Step: Decodable, Sendable, Equatable {
        let added: Int, deleted: Int, changed: Int
        let isMoved: Bool, hasOtherGroups: Bool

        public var summary: String {
            var parts: [String] = []
            if added > 0 { parts.append(tr("added \(added) rules")) }
            if deleted > 0 { parts.append(tr("deleted \(deleted) rules")) }
            if changed > 0 { parts.append(tr("changed \(changed) rules")) }
            if isMoved { parts.append(tr("moved rules")) }
            if hasOtherGroups { parts.append(tr("changed groups")) }
            return parts.isEmpty ? tr("changed rules") : parts.joined(separator: ", ")
        }
    }

    public struct Steps: Decodable, Sendable, Equatable {
        public var undo: Step?, redo: Step?
        public init() {}
    }

    public struct NextStep: Decodable, Sendable {
        public let returning: [Rule]
        public let order: [UUID]?
    }

    public func note(_ note: HistoryNote) throws -> Steps { try history(note.rawValue) }

    public func nextStep(isRedo: Bool) throws -> NextStep { try history("next", isRedo: isRedo) }

    private struct HistoryBlock: Encodable {
        let `do`: String
        let isRedo: Bool?
    }

    private func history<Found: Decodable>(_ name: String, isRedo: Bool? = nil) throws -> Found {
        let bytes = [UInt8](try JSONEncoder().encode(HistoryBlock(do: name, isRedo: isRedo)))
        return try answer(bytes.withUnsafeBufferPointer { engf_live_setup_history(setup, $0.baseAddress, $0.count) })
    }


    public enum End {
        case time, logout
        case launch(afterRestart: Bool, afterLogout: Bool)
        case quit(app: String, pattern: String?)
    }

    public func endedRules(_ end: End, now: Date = Date()) throws -> [UUID] {
        struct Block: Encodable {
            var when: String, now: Double
            var isRestarted: Bool?, isLoggedOut: Bool?, app: String?, pattern: String?
        }
        struct Ended: Decodable { let ids: [UUID] }
        let time = now.timeIntervalSinceReferenceDate
        let block = switch end {
        case .time: Block(when: "time", now: time)
        case .logout: Block(when: "logout", now: time)
        case .launch(let restarted, let loggedOut): Block(when: "launch", now: time, isRestarted: restarted, isLoggedOut: loggedOut)
        case .quit(let app, let pattern): Block(when: "quit", now: time, app: app, pattern: pattern)
        }
        let bytes = [UInt8](try JSONEncoder().encode(block))
        let ended: Ended = try answer(bytes.withUnsafeBufferPointer { engf_live_setup_ended_rules(setup, $0.baseAddress, $0.count) })
        return ended.ids
    }

    public func countMatches(_ matches: [UUID: (count: Int, at: Date)]) {
        guard !matches.isEmpty else { return }
        let all = Array(matches), ids = Self.bytes(of: all.map(\.key))
        engf_live_setup_count_matches(setup, ids, all.map { Int64($0.value.count) }, all.map { $0.value.at.timeIntervalSinceReferenceDate }, all.count)
    }

    public func forgetMatches() { engf_live_setup_count_matches(setup, nil, nil, nil, 0) }

    private static func bytes(of ids: [UUID]) -> [UInt8] {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(ids.count * 16)
        for id in ids { withUnsafeBytes(of: id.uuid) { bytes.append(contentsOf: $0) } }
        return bytes
    }

    public func written(_ kind: Kind, _ revision: Int64) { engf_live_setup_written(setup, kind.rawValue, revision) }

    public func count(_ kind: Kind) -> Int { engf_live_setup_count(setup, kind.rawValue) }

    public func state() throws -> State { try answer(engf_live_setup_state(setup)) }

    public struct State: Decodable {
        public let schedules: [Schedule], portGroups: [PortGroup], appGroups: [AppGroup], hostGroups: [HostGroup], rules: [Rule]
        public let groups: [RuleGroup], profiles: [Profile], separators: [RuleSeparator], layout: Layout
    }

    public func isShown<Item: LiveSetupItem>(as items: [Item]) -> Bool {
        guard let copy = try? Self.encoder.encode(items) else { return false }
        return [UInt8](copy).withUnsafeBufferPointer { engf_live_setup_is_shown_as(setup, Item.kind.rawValue, $0.baseAddress, $0.count) }
    }

    public func isShown(order: [UUID]?, places: [UUID: UUID]) -> Bool {
        struct Mirror: Encodable { let ids: [UUID]?, places: [UUID] }
        guard let copy = try? Self.encoder.encode(Mirror(ids: order, places: places.flatMap { [$0, $1] })) else { return false }
        return [UInt8](copy).withUnsafeBufferPointer { engf_live_setup_is_order_shown_as(setup, $0.baseAddress, $0.count) }
    }


    private struct Block: Encodable {
        let `do`: [Command]
        let now: Double
        let isShown: Bool
        let reading: Reading?
        let permitted: Int64?
    }

    private struct Reply: Decodable {
        enum Result: String, Decodable { case done, refused, question }
        let result: Result
        let permit: Int64?
        let why: Refusal?
        let at: Int?, item: Int?
        let push: Bool?
        let changes: Changes?
        let left: [Left]?
        let layout: Layout?
    }

    private struct Waiting: Decodable {
        struct Write: Decodable {
            let kind: String
            let text: String?
            let items: [Unwritten.Item]?
            let gone: [UUID]?
        }
        let write: [Write]
        let revision: Int64
    }

    private static let encoder = JSONEncoder(), decoder = JSONDecoder()

    private func send(_ commands: [Command], now: Date, isShown: Bool, reading: Reading?, permitted: Int64?) throws -> Reply {
        let block = [UInt8](try Self.encoder.encode(Block(do: commands, now: now.timeIntervalSinceReferenceDate, isShown: isShown, reading: reading, permitted: permitted)))
        return try answer(block.withUnsafeBufferPointer { engf_live_setup_run(setup, $0.baseAddress, $0.count) })
    }

    private func answer<T: Decodable>(_ length: Int) throws -> T {
        try Self.decoder.decode(T.self, from: Data(WireReader.filled(room: length) { engf_live_setup_answer(setup, $0, $1) }))
    }
}

public protocol LiveSetupItem: Codable, Identifiable, Sendable where ID == UUID {
    static var kind: LiveSetup.Kind { get }
}

extension Schedule: LiveSetupItem { public static var kind: LiveSetup.Kind { .schedules } }
extension PortGroup: LiveSetupItem { public static var kind: LiveSetup.Kind { .portGroups } }
extension AppGroup: LiveSetupItem { public static var kind: LiveSetup.Kind { .appGroups } }
extension HostGroup: LiveSetupItem { public static var kind: LiveSetup.Kind { .hostGroups } }
extension Rule: LiveSetupItem { public static var kind: LiveSetup.Kind { .rules } }
extension RuleGroup: LiveSetupItem { public static var kind: LiveSetup.Kind { .groups } }
extension Profile: LiveSetupItem { public static var kind: LiveSetup.Kind { .profiles } }
extension RuleSeparator: LiveSetupItem { public static var kind: LiveSetup.Kind { .separators } }

public struct ListChange<Item: LiveSetupItem>: Decodable, Sendable {
    public let gone: [UUID]
    public let items: [Item]
    public let order: [UUID]?

    public func apply(to list: inout [Item]) {
        let gone = Set(gone)
        list.removeAll { gone.contains($0.id) }
        var places = Dictionary(list.enumerated().map { ($1.id, $0) }, uniquingKeysWith: { first, _ in first })
        for item in items {
            if let place = places[item.id] { list[place] = item } else { places[item.id] = list.count; list.append(item) }
        }
        guard let order else { return }
        var waiting = Dictionary(grouping: list.reversed(), by: \.id)
        list = order.compactMap { waiting[$0]?.popLast() }
    }

    public func applied(to list: [Item]) -> [Item] {
        var next = list
        apply(to: &next)
        return next
    }
}
