import ENGFRust
import Foundation

public enum LocalModelLimit {
    public static let mark = "Blocks what a local AI model sends"
    static let listedMark = stored("Blocks what a local AI model sends")

    public static func rule(for model: LocalModel, groupID: UUID) -> Rule? {
        let naming = engf_model_naming(model.offer.rawValue, model.isFile, model.reach.rawValue)
        guard let app = model.app, naming & 1 != 0 else { return nil }
        var ref = app.ref(by: naming & 2 != 0 ? .path : .signature)
        if ref.identifyBy == .path {
            ref.pinnedHash = nil
            ref.path = VersionedPath.pattern(for: app.path) ?? app.path
        }
        var condition = RuleCondition(app: .app(ref), server: .any, port: .any, transport: .any, direction: .outgoing)
        if naming & 4 != 0 {
            guard let script = model.script else { return nil }
            condition.script = ScriptRef(path: script, sha256: nil)
        }
        var rule = Rule(notes: mark, action: .deny, condition: condition, groupID: groupID)
        rule.isPriority = true
        rule.coversHelpers = naming & 8 != 0 ? true : nil
        return rule
    }

    public struct Difference: OptionSet, Sendable {
        public var rawValue: UInt8
        public init(rawValue: UInt8) { self.rawValue = rawValue }
        public static let program = Self(rawValue: 1), priority = Self(rawValue: 2), rest = Self(rawValue: 4)

        public static func of(_ rule: Rule, from wanted: Rule) -> Self {
            guard case .app(let theirs) = rule.condition.app, case .app(var ours) = wanted.condition.app else { return .rest }
            var found: Self = []
            (ours.name, ours.letter, ours.tileHex, ours.signingIdentifier) = (theirs.name, theirs.letter, theirs.tileHex, theirs.signingIdentifier)
            if ours.identifyBy == .signature, theirs.identifyBy == .signature { ours.path = theirs.path }
            if ours != theirs { found.insert(.program) }
            if rule.isPriority != wanted.isPriority { found.insert(.priority) }
            var same = wanted
            (same.id, same.name, same.notes, same.groupID, same.isEnabled) = (rule.id, rule.name, rule.notes, rule.groupID, rule.isEnabled)
            (same.createdAt, same.modifiedAt, same.lastMatchedAt, same.matchCount, same.sortOrder) = (rule.createdAt, rule.modifiedAt, rule.lastMatchedAt, rule.matchCount, rule.sortOrder)
            (same.isPriority, same.isManaged, same.isUnapproved, same.condition.app) = (rule.isPriority, rule.isManaged, rule.isUnapproved, rule.condition.app)
            if same.condition.script?.path == rule.condition.script?.path { same.condition.script = rule.condition.script }
            if same != rule { found.insert(.rest) }
            return found
        }
    }

    public struct Obstacles: OptionSet, Sendable {
        public var rawValue: UInt8
        public init(rawValue: UInt8) { self.rawValue = rawValue }
        public static let otherMac = Self(rawValue: 1), sectionOff = Self(rawValue: 2), groupOff = Self(rawValue: 4), profile = Self(rawValue: 8), notApplied = Self(rawValue: 16)
    }

    public struct Candidate: Sendable {
        public var isOurs: Bool, isOn: Bool, difference: Difference, obstacles: Obstacles

        public init(isOurs: Bool, isOn: Bool, difference: Difference, obstacles: Obstacles) {
            (self.isOurs, self.isOn, self.difference, self.obstacles) = (isOurs, isOn, difference, obstacles)
        }
    }

    public struct Circumstances: Sendable {
        public var hasProgram = false, hasGroup = false, isFiltering = false, isStillAllowed = false, isStillOpen = false
        public init() {}
    }

    public enum State: UInt8, Sendable {
        case unavailable, off, on
        case ownRule
    }

    public enum Reason: UInt8, Sendable, CaseIterable {
        case none, sharedProgram, movingScript, noProgram, noGroup, notFiltering, otherMac, sectionOff, groupOff, profile, notApplied, oldProgram, stillAllowed, stillOpen
    }

    public struct Decision: Sendable, Equatable {
        public var state: State
        public var reason: Reason
        public var rule: Int?
        public var restores: Int?
        public var deletes: [Int]
        public var first: [Int] = []

        public var isHeld: Bool { (state == .on || state == .ownRule) && reason == .none }
    }

    public static func decide(_ offer: LocalModel.Offer, _ now: Circumstances, _ rules: [Candidate], holder: Holder = .init(), openings: [Opening] = []) -> Decision {
        let question = RuleWire.written { w in
            w.byte(offer.rawValue)
            for fact in [now.hasProgram, now.hasGroup, now.isFiltering, now.isStillAllowed, now.isStillOpen] { w.flag(fact) }
            w.list(rules) { w, rule in w.flag(rule.isOurs); w.flag(rule.isOn); w.byte(rule.difference.rawValue); w.byte(rule.obstacles.rawValue) }
            w.flag(holder.isPriority); w.flag(holder.place != nil); w.number(holder.place ?? 0)
            w.list(openings) { w, rule in w.flag(rule.isManaged); w.flag(rule.isPriority); w.number(rule.place); w.byte(rule.specificity); w.flag(rule.namesHelper) }
        }
        var r = WireReader(WireReader.filled { out, room in question.read { engf_model_limit($0, $1, out, room) } })
        func place(_ number: UInt32) -> Int? { rules.indices.contains(Int(number)) ? Int(number) : nil }
        guard let state = r.number(UInt8.self).flatMap(State.init), let reason = r.number(UInt8.self).flatMap(Reason.init), let rule = r.number(UInt32.self),
              let restores = r.number(UInt32.self), let deletes = r.list({ $0.number(UInt32.self) }), let first = r.list({ $0.number(UInt32.self) }) else {
            return Decision(state: .unavailable, reason: .noProgram, deletes: [])
        }
        return Decision(state: state, reason: reason, rule: place(rule), restores: place(restores), deletes: deletes.compactMap(place),
                        first: first.map(Int.init).filter(openings.indices.contains))
    }
}
