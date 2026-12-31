import ENGFRust
import Foundation

public final class AuditLog: @unchecked Sendable {
    public enum Check: Equatable, Sendable {
        case intact(entries: Int)
        case broken(atEntry: Int)
    }

    public struct Record: Sendable, Hashable, Identifiable {
        public var sequence: Int
        public var time: Date
        public var event: String
        public var detail: String
        public var previous: String
        public var hash: String
        public var id: Int { sequence }

        public init(sequence: Int, time: Date, event: String, detail: String, previous: String = "", hash: String = "") {
            self.sequence = sequence; self.time = time; self.event = event; self.detail = detail
            self.previous = previous; self.hash = hash
        }

        fileprivate init?(line: Data) {
            let bytes = line.withUnsafeBytes { line in
                WireReader.filled { engf_audit_read(line.bindMemory(to: UInt8.self).baseAddress, line.count, $0, $1) }
            }
            var reader = WireReader(bytes)
            self.init(&reader)
        }

        fileprivate init?(_ reader: inout WireReader) {
            guard let sequence = reader.number(Int64.self), let time = reader.number(Int64.self), let event = reader.text(),
                  let detail = reader.text(), let previous = reader.text(), let hash = reader.text() else { return nil }
            self.init(sequence: Int(sequence), time: Date(timeIntervalSince1970: TimeInterval(time)), event: event, detail: detail,
                      previous: previous, hash: hash)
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

    public let url: URL
    private let queue = DispatchQueue(label: "engf.audit")
    private var tail: (sequence: Int, hash: String)?
    private var forwarder: (@Sendable ([Record]) -> Void)?
    private var cursorURL: URL { url.appendingPathExtension("forwarded") }

    public init(url: URL) { self.url = url }

    public func append(_ event: String, _ detail: String, at date: Date = Date()) {
        queue.async { self.write(event, detail, at: date) }
    }

    public func forward(backlog limit: Int, to handler: (@Sendable ([Record]) -> Void)?) {
        queue.async {
            self.forwarder = handler
            guard let handler else { return }
            let newest = self.reversedLines().lazy.compactMap(Record.init(line:)).prefix(limit)
            let batch = Self.backlog(newestFirst: Array(newest), after: self.readCursor(), limit: limit)
            guard let last = batch.last else { return }
            handler(batch)
            self.writeCursor(last.sequence)
        }
    }

    public static func backlog(newestFirst: [Record], after cursor: Int, limit: Int) -> [Record] {
        let newer = newestFirst.prefix(max(0, limit)).filter { $0.sequence > cursor }
        if newer.isEmpty, limit > 0, let newest = newestFirst.first, newest.sequence < cursor { return [newest] }
        return newer.reversed()
    }

    private func readCursor() -> Int {
        (try? String(contentsOf: cursorURL, encoding: .utf8)).flatMap { Int($0.trimmingCharacters(in: .whitespacesAndNewlines)) } ?? 0
    }

    private func writeCursor(_ sequence: Int) {
        try? Data("\(sequence)\n".utf8).write(to: cursorURL, options: .atomic)
    }

    public func flush() { queue.sync {} }

    public func verify() -> Check {
        queue.sync {
            let chain = engf_audit_chain_new()
            defer { engf_audit_chain_free(chain) }
            var count = 0
            var broken = false
            forEachLine { line in
                broken = !line.withUnsafeBytes { engf_audit_chain_add(chain, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
                if !broken { count += 1 }
                return !broken
            }
            return broken ? .broken(atEntry: count + 1) : .intact(entries: count)
        }
    }

    public func entries(since: Date = .distantPast, until: Date = .distantFuture, limit: Int) -> [Record] {
        guard limit > 0 else { return [] }
        return queue.sync {
            var found: [Record] = []
            for line in reversedLines() {
                guard let record = Record(line: line) else { continue }
                if record.time < since { break }
                guard record.time <= until else { continue }
                found.append(record)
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

    private static func next(after last: (sequence: Int, hash: String), _ event: String, _ detail: String, at date: Date) -> (line: String, Record)? {
        var previous = last.hash, event = event, detail = detail
        let bytes = previous.withUTF8 { previous in event.withUTF8 { event in detail.withUTF8 { detail in
            func text(_ bytes: UnsafeBufferPointer<UInt8>) -> EngfText { EngfText(bytes: bytes.baseAddress, length: bytes.count) }
            return WireReader.filled {
                engf_audit_next(Int64(last.sequence), text(previous), Int64(date.timeIntervalSince1970), text(event), text(detail), $0, $1)
            }
        } } }
        var reader = WireReader(bytes)
        guard let line = reader.text(), let entry = Record(&reader) else { return nil }
        return (line, entry)
    }

    private func write(_ event: String, _ detail: String, at date: Date) {
        let last = tail ?? reversedLines().lazy.compactMap(Record.init(line:)).first.map { ($0.sequence, $0.hash) } ?? (0, "")
        guard let (line, entry) = Self.next(after: last, event, detail, at: date) else { return }
        if !FileManager.default.fileExists(atPath: url.path) {
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        guard let handle = try? FileHandle(forWritingTo: url) else { return }
        defer { try? handle.close() }
        guard (try? handle.seekToEnd()) != nil, (try? handle.write(contentsOf: Data(line.utf8))) != nil else { return }
        tail = (entry.sequence, entry.hash)
        if let forwarder {
            forwarder([entry])
            writeCursor(entry.sequence)
        }
    }
}
