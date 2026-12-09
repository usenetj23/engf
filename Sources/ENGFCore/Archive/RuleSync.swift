import Foundation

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

    public static func differences(theirs: [Rule], mine: [Rule], now: Date = Date()) -> (added: [Rule], changed: [Rule]) {
        let byID = Dictionary(mine.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        var added: [Rule] = [], changed: [Rule] = []
        for rule in theirs {
            if case .until(let end) = rule.lifetime, end <= now { continue }
            if let local = byID[rule.id] {
                if !saysTheSame(rule, local), lastChange(rule) > lastChange(local) { changed.append(rule) }
            } else if !mine.contains(where: { $0.action == rule.action && $0.condition == rule.condition }) {
                added.append(rule)
            }
        }
        return (added, changed)
    }

    private static func lastChange(_ rule: Rule) -> Date { rule.modifiedAt ?? rule.createdAt }

    private static func saysTheSame(_ a: Rule, _ b: Rule) -> Bool {
        a.action == b.action && a.condition == b.condition && a.isEnabled == b.isEnabled && a.isPriority == b.isPriority
            && a.lifetime == b.lifetime && a.name == b.name && a.notes == b.notes && a.extras == b.extras && a.scheduleID == b.scheduleID && a.machineID == b.machineID && a.scheduledAction == b.scheduledAction
    }
}
