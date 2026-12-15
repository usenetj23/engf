import CryptoKit
import Foundation

public final class AuditLog: @unchecked Sendable {
    public enum Check: Equatable, Sendable {
        case intact(entries: Int)
        case broken(atEntry: Int)
    }

    private struct Entry: Codable {
        var sequence: Int
        var time: Int
        var event: String
        var detail: String
        var previous: String
        var hash: String

        func expectedHash() -> String {
            var body = self
            body.hash = ""
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            return ConfigurationWatch.digest(of: (try? encoder.encode(body)) ?? Data())
        }
    }

    public struct Record: Sendable, Hashable, Identifiable {
        public var sequence: Int
        public var time: Date
        public var event: String
        public var detail: String
        public var id: Int { sequence }

        public init(sequence: Int, time: Date, event: String, detail: String) {
            self.sequence = sequence; self.time = time; self.event = event; self.detail = detail
        }
    }

    public struct Finding: Sendable, Hashable {
        public var severity: AlertSeverity
        public var kind: SecurityAlertKind
        public var subject: String

        public static func parse(_ detail: String) -> Finding? {
            let parts = detail.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2, let severity = AlertSeverity(rawValue: String(parts[0])) else { return nil }
            let rest = parts[1]
            let split = rest.firstIndex(of: "|")
            let kindText = split.map { String(rest[..<$0]) } ?? String(rest)
            guard let kind = SecurityAlertKind(rawValue: kindText) else { return nil }
            return Finding(severity: severity, kind: kind, subject: split.map { String(rest[rest.index(after: $0)...]) } ?? "")
        }
    }

    private static let genesis = String(repeating: "0", count: 64)

    public let url: URL
    private let queue = DispatchQueue(label: "engf.audit")
    private var tail: (sequence: Int, hash: String)?

    public init(url: URL) { self.url = url }

    public func append(_ event: String, _ detail: String, at date: Date = Date()) {
        queue.async { self.write(event, detail, at: date) }
    }

    public func flush() { queue.sync {} }

    public func verify() -> Check {
        queue.sync {
            var previous = Self.genesis
            var count = 0
            var broken = false
            forEachLine { line in
                guard let entry = try? JSONDecoder().decode(Entry.self, from: line),
                      entry.sequence == count + 1, entry.previous == previous, entry.hash == entry.expectedHash() else {
                    broken = true
                    return false
                }
                previous = entry.hash
                count += 1
                return true
            }
            return broken ? .broken(atEntry: count + 1) : .intact(entries: count)
        }
    }

    public func entries(since: Date = .distantPast, until: Date = .distantFuture, limit: Int) -> [Record] {
        guard limit > 0 else { return [] }
        return queue.sync {
            var found: [Record] = []
            let decoder = JSONDecoder()
            for line in reversedLines() {
                guard let entry = try? decoder.decode(Entry.self, from: line) else { continue }
                let time = Date(timeIntervalSince1970: TimeInterval(entry.time))
                if time < since { break }
                guard time <= until else { continue }
                found.append(Record(sequence: entry.sequence, time: time, event: entry.event, detail: entry.detail))
                if found.count == limit { break }
            }
            return found
        }
    }

    static let maximumReadBytes = 16 << 20
    private static let chunkBytes = 256 << 10

    private func reversedLines() -> AnySequence<Data> {
        guard let handle = try? FileHandle(forReadingFrom: url), let end = try? handle.seekToEnd() else {
            return AnySequence([])
        }
        var offset = end
        var carry = Data()
        var pending: [Data] = []
        var read: UInt64 = 0
        return AnySequence(AnyIterator {
            while pending.isEmpty {
                guard offset > 0, read < UInt64(Self.maximumReadBytes) else {
                    defer { carry = Data() }
                    if offset == 0, !carry.isEmpty { try? handle.close(); return carry }
                    try? handle.close()
                    return nil
                }
                let size = min(UInt64(Self.chunkBytes), offset)
                offset -= size
                read += size
                guard (try? handle.seek(toOffset: offset)) != nil, let chunk = try? handle.read(upToCount: Int(size)) else {
                    try? handle.close()
                    return nil
                }
                var block = chunk + carry
                if let first = block.firstIndex(of: 0x0A) {
                    carry = offset == 0 ? Data() : Data(block[block.startIndex..<first])
                    let startOfLines = offset == 0 ? block.startIndex : block.index(after: first)
                    block = Data(block[startOfLines...])
                    pending = block.split(separator: 0x0A).map { Data($0) }.reversed()
                } else {
                    carry = block
                    if offset == 0 { pending = [carry]; carry = Data() }
                }
            }
            return pending.removeFirst()
        })
    }

    private func forEachLine(_ body: (Data) -> Bool) {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return }
        defer { try? handle.close() }
        var carry = Data()
        while let chunk = try? handle.read(upToCount: 256 * 1024), !chunk.isEmpty {
            carry.append(chunk)
            var start = carry.startIndex
            while let newline = carry[start...].firstIndex(of: 0x0A) {
                let line = carry[start..<newline]
                start = carry.index(after: newline)
                if !line.isEmpty, !body(Data(line)) { return }
            }
            carry = Data(carry[start...])
        }
        if !carry.isEmpty { _ = body(carry) }
    }

    private func write(_ event: String, _ detail: String, at date: Date) {
        let last = tail ?? reversedLines().lazy.compactMap { try? JSONDecoder().decode(Entry.self, from: $0) }.first
            .map { (sequence: $0.sequence, hash: $0.hash) } ?? (0, Self.genesis)
        var entry = Entry(sequence: last.sequence + 1, time: Int(date.timeIntervalSince1970), event: event,
                          detail: detail, previous: last.hash, hash: "")
        entry.hash = entry.expectedHash()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        guard var data = try? encoder.encode(entry) else { return }
        data.append(0x0A)
        if !FileManager.default.fileExists(atPath: url.path) {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        guard let handle = try? FileHandle(forWritingTo: url) else { return }
        defer { try? handle.close() }
        guard (try? handle.seekToEnd()) != nil, (try? handle.write(contentsOf: data)) != nil else { return }
        tail = (entry.sequence, entry.hash)
    }
}
