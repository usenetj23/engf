import Foundation

public struct RuleSetSnapshot: Sendable, Equatable {
    public var order: [UUID]?
    public var rules: [Rule]
    public var groups: [RuleGroup]
    public var appGroups: [AppGroup]
    public var hostGroups: [HostGroup]
    public var portGroups: [PortGroup]

    public init(rules: [Rule], groups: [RuleGroup], appGroups: [AppGroup], hostGroups: [HostGroup], portGroups: [PortGroup], order: [UUID]? = nil) {
        self.order = order
        self.rules = rules.filter { $0.lifetime == .forever }.map { rule in
            var kept = rule
            kept.matchCount = 0
            kept.lastMatchedAt = nil
            return kept
        }
        self.groups = groups
        self.appGroups = appGroups
        self.hostGroups = hostGroups
        self.portGroups = portGroups
    }

    public static func == (a: RuleSetSnapshot, b: RuleSetSnapshot) -> Bool {
        a.rules == b.rules && a.groups == b.groups && a.appGroups == b.appGroups && a.hostGroups == b.hostGroups
            && a.portGroups == b.portGroups && a.orderDiffers(from: b) == false
    }

    func orderDiffers(from old: RuleSetSnapshot) -> Bool {
        guard let new = order, let was = old.order else { return false }
        let shared = Set(new).intersection(was)
        return new.filter(shared.contains) != was.filter(shared.contains)
    }

    public func summary(since old: RuleSetSnapshot) -> String {
        let before = Dictionary(old.rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let after = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let added = after.keys.filter { before[$0] == nil }.count
        let removed = before.keys.filter { after[$0] == nil }.count
        let changed = after.filter { id, rule in before[id].map { $0 != rule } ?? false }.count
        var parts: [String] = []
        func noun(_ n: Int) -> String { n == 1 ? "1 rule" : "\(n) rules" }
        if added > 0 { parts.append("added \(noun(added))") }
        if removed > 0 { parts.append("deleted \(noun(removed))") }
        if changed > 0 { parts.append("changed \(noun(changed))") }
        if orderDiffers(from: old) { parts.append("moved rules") }
        if groups != old.groups || appGroups != old.appGroups || hostGroups != old.hostGroups || portGroups != old.portGroups {
            parts.append("changed groups")
        }
        return parts.isEmpty ? "changed rules" : parts.joined(separator: ", ")
    }
}

public struct RuleHistory: Sendable {
    public static let limit = 10

    struct Entry: Sendable {
        var before: RuleSetSnapshot
        var summary: String
    }

    private var current: RuleSetSnapshot?
    private var undoStack: [Entry] = []
    private var redoStack: [Entry] = []

    public init() {}

    public var undoSummary: String? { undoStack.last?.summary }
    public var redoSummary: String? { redoStack.last?.summary }

    public mutating func observe(_ now: RuleSetSnapshot) {
        guard let was = current else { current = now; return }
        guard now != was else {
            if now.order != was.order { current = now }
            return
        }
        undoStack.append(Entry(before: was, summary: now.summary(since: was)))
        if undoStack.count > Self.limit { undoStack.removeFirst(undoStack.count - Self.limit) }
        redoStack.removeAll()
        current = now
    }

    public mutating func undo() -> RuleSetSnapshot? {
        guard let entry = undoStack.popLast(), let now = current else { return nil }
        redoStack.append(Entry(before: now, summary: entry.summary))
        current = entry.before
        return entry.before
    }

    public mutating func redo() -> RuleSetSnapshot? {
        guard let entry = redoStack.popLast(), let now = current else { return nil }
        undoStack.append(Entry(before: now, summary: entry.summary))
        current = entry.before
        return entry.before
    }
}
