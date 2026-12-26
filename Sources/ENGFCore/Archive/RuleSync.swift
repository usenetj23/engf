import Foundation
import CryptoKit

public enum RuleSync {
    public static let fileSuffix = ".engfrules.json"
    private static let maxFiles = 32

    public static func fileName(machine: String, id: String) -> String {
        let name = machine.filter { $0.isLetter || $0.isNumber || " -_’'".contains($0) }.prefix(40)
        return "\(name.isEmpty ? "Mac" : String(name)) (\(id.prefix(8)))\(fileSuffix)"
    }

    public struct Peer: Sendable, Equatable {
        public var name: String
        public var modified: Date
        public var archive: RulesArchive

        public init(name: String, modified: Date, archive: RulesArchive) {
            self.name = name; self.modified = modified; self.archive = archive
        }
    }

    public static func isCompatible(theirs: String?, mine: String) -> Bool {
        guard let theirs, let a = series(theirs), let b = series(mine) else { return false }
        return a == b
    }

    private static func series(_ version: String) -> [Substring]? {
        let parts = version.split(separator: ".")
        return parts.count >= 2 ? Array(parts.prefix(2)) : nil
    }

    public static func peers(in folder: URL, ownID: String) -> [Peer] {
        let own = "(\(ownID.prefix(8)))\(fileSuffix)"
        let keys: Set<URLResourceKey> = [.fileSizeKey, .isRegularFileKey, .contentModificationDateKey]
        let files = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: Array(keys))) ?? []
        return files.filter { $0.lastPathComponent.hasSuffix(fileSuffix) && !$0.lastPathComponent.hasSuffix(own) }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }.prefix(maxFiles)
            .compactMap { url in
                guard let values = try? url.resourceValues(forKeys: keys), values.isRegularFile == true,
                      (values.fileSize ?? .max) <= RulesArchive.maxBytes,
                      let data = try? Data(contentsOf: url), let archive = try? RulesArchive.decode(data) else { return nil }
                return Peer(name: String(url.lastPathComponent.dropLast(fileSuffix.count)),
                            modified: values.contentModificationDate ?? archive.exportedAt, archive: archive)
            }
    }

    public static func write(_ data: Data, to file: URL) throws {
        if var old = (try? Data(contentsOf: file)).flatMap({ try? RulesArchive.decode($0) }), let new = try? RulesArchive.decode(data) {
            old.exportedAt = new.exportedAt
            if old == new { return }
        }
        try data.write(to: file, options: .atomic)
    }

    public static func differences(theirs: [Rule], mine: [Rule], now: Date = Date(),
                                   deleted: [UUID: Date] = [:]) -> (added: [Rule], changed: [Rule]) {
        let byID = Dictionary(mine.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var added: [Rule] = [], changed: [Rule] = []
        for rule in theirs {
            if case .until(let end) = rule.lifetime, end <= now { continue }
            if let local = byID[rule.id] {
                if !saysTheSame(rule, local), lastChange(rule) > lastChange(local) { changed.append(rule) }
            } else if let deletedAt = deleted[rule.id], lastChange(rule) <= deletedAt {
                continue
            } else if !mine.contains(where: { $0.action == rule.action && $0.condition == rule.condition }) {
                added.append(rule)
            }
        }
        return (added, changed)
    }

    public static func deletions(theirs: [RulesArchive.Tombstone], mine: [Rule]) -> [Rule] {
        let at = Dictionary(theirs.map { ($0.id, $0.at) }, uniquingKeysWith: { max($0, $1) })
        return mine.filter { rule in
            guard let deletedAt = at[rule.id], !BuiltInRules.isBuiltIn(ruleID: rule.id) else { return false }
            return lastChange(rule) <= deletedAt
        }
    }

    public static func mayReplace(_ mine: Rule, with theirs: Rule, theirLists: [HostGroup], myLists: [HostGroup]) -> Bool {
        guard hasOwnList(mine) || hasOwnList(theirs) else { return true }
        guard mine.action == .allow || theirs.action != .allow else { return false }
        guard hasOwnList(mine), let held = myLists.first(where: { $0.id == mine.id }) else { return true }
        guard hasOwnList(theirs), let list = theirLists.first(where: { $0.id == mine.id }) else { return false }
        return mine.action != .deny || Set(list.entries).isSuperset(of: held.entries)
    }

    public static func stricterLists(theirs: [Rule], mine: [Rule]) -> [Rule] {
        let allowed = Set(mine.lazy.filter { $0.action == .allow && hasOwnList($0) }.map(\.id))
        return theirs.filter { ($0.action == .deny || $0.action == .ask) && $0.isEnabled && hasOwnList($0) && allowed.contains($0.id) }
    }

    static func hasOwnList(_ rule: Rule) -> Bool { rule.condition.server == .group(rule.id) }

    public static func extendedLists(theirRules: [Rule], theirs: [HostGroup], myRules: [Rule], mine: [HostGroup], action: RuleAction) -> [HostGroup] {
        let rules = Dictionary(myRules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let lists = Dictionary(mine.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let offered = Dictionary(theirs.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return theirRules.compactMap { rule in
            guard rule.action == action, rule.condition.server == .group(rule.id), let list = offered[rule.id], var held = lists[rule.id],
                  rules[rule.id]?.action == action else { return nil }
            let known = Set(held.entries)
            let added = list.entries.filter { entry in
                guard !known.contains(entry), let server = HostGroup.matchers(for: entry).first else { return false }
                var one = rule
                one.condition.server = server
                return !isDecidedOtherwise(one, by: myRules, lists: action == .allow ? mine : [])
            }
            guard !added.isEmpty else { return nil }
            held.entries = Array((held.entries + added).prefix(HostGroup.maxEntries))
            return held.entries.count > known.count ? held : nil
        }
    }

    public static func isDecidedOtherwise(_ rule: Rule, by mine: [Rule], lists: [HostGroup]) -> Bool {
        mine.contains { other in
            other.isEnabled && other.action != rule.action && other.action != .pass
                && (RuleFolding.isSame(other.condition, rule.condition) || RuleFolding.holds(rule.condition, other, in: lists))
        }
    }

    public static func changed<T: Identifiable & Equatable>(theirs: [T], mine: [T]) -> [T] {
        let byID = Dictionary(mine.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        return theirs.filter { item in byID[item.id].map { $0 != item } ?? false }
    }

    public static func digest<T: Encodable>(_ value: T) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        let data = (try? encoder.encode(value)) ?? Data()
        let canonical = (try? JSONSerialization.jsonObject(with: data, options: .fragmentsAllowed))
            .flatMap { try? JSONSerialization.data(withJSONObject: sortedArrays($0), options: [.sortedKeys, .fragmentsAllowed]) } ?? data
        return SHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
    }

    private static func sortedArrays(_ value: Any) -> Any {
        switch value {
        case let object as [String: Any]: return object.mapValues(sortedArrays)
        case let array as [Any]:
            let text = { (item: Any) in
                (try? JSONSerialization.data(withJSONObject: item, options: [.sortedKeys, .fragmentsAllowed])).map { String(decoding: $0, as: UTF8.self) } ?? ""
            }
            return array.map(sortedArrays).map { ($0, text($0)) }.sorted { $0.1 < $1.1 }.map(\.0)
        default: return value
        }
    }

    private static func lastChange(_ rule: Rule) -> Date { rule.modifiedAt ?? rule.createdAt }

    private static func saysTheSame(_ a: Rule, _ b: Rule) -> Bool {
        a.action == b.action && a.condition == b.condition && a.isEnabled == b.isEnabled && a.isPriority == b.isPriority
            && a.lifetime == b.lifetime && a.name == b.name && a.notes == b.notes && a.extras == b.extras && a.scheduleID == b.scheduleID && a.machineID == b.machineID && a.scheduledAction == b.scheduledAction
    }
}
