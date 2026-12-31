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
        if let old = (try? Data(contentsOf: file)).flatMap({ try? ArchiveFile.read(.rules, $0) }), let new = try? ArchiveFile.read(.rules, data),
           old.saysTheSame(as: new) { return }
        try data.write(to: file, options: .atomic)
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
}
