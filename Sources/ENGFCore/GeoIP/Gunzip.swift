import Compression
import ENGFRust
import Foundation

public enum Gunzip {
    public enum Failure: Error, Equatable, Sendable {
        case notGzip, truncated, tooLarge
        case sizeMismatch(expected: UInt32, actual: UInt64)
    }

    private static let headerReach = 64 * 1024
    private static let trailerLength: UInt64 = 8

    private struct Layout {
        var body: Range<UInt64>
        var expectedSize: UInt32

        init(_ archive: FileHandle) throws {
            let length = try archive.seekToEnd()
            try archive.seek(toOffset: 0)
            let start = UInt64(try headerLength(archive.read(upToCount: Int(min(length, UInt64(headerReach)))) ?? Data()))
            guard length >= start + trailerLength else { throw Failure.truncated }
            try archive.seek(toOffset: length - 4)
            guard let size = try archive.read(upToCount: 4), size.count == 4 else { throw Failure.truncated }
            body = start..<length - trailerLength
            expectedSize = size.reversed().reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        }
    }

    @discardableResult
    public static func decompress(_ source: URL, to destination: URL, chunkSize: Int = 1 << 20, limit: UInt64 = .max) throws -> UInt64 {
        let archive = try FileHandle(forReadingFrom: source)
        defer { try? archive.close() }
        let layout = try Layout(archive)
        _ = FileManager.default.createFile(atPath: destination.path, contents: nil)
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }
        try output.truncate(atOffset: 0)
        let written = try inflate(layout.body, of: archive, into: Sink(output, limit: limit), chunkSize: UInt64(chunkSize))
        guard UInt32(truncatingIfNeeded: written) == layout.expectedSize else {
            throw Failure.sizeMismatch(expected: layout.expectedSize, actual: written)
        }
        return written
    }

    private static func inflate(_ body: Range<UInt64>, of archive: FileHandle, into sink: Sink, chunkSize: UInt64) throws -> UInt64 {
        let inflater = try OutputFilter(.decompress, using: .zlib) { sink.take($0) }
        try archive.seek(toOffset: body.lowerBound)
        var offset = body.lowerBound
        while offset < body.upperBound {
            let want = Int(min(chunkSize, body.upperBound - offset))
            guard let piece = try archive.read(upToCount: want), !piece.isEmpty else { throw Failure.truncated }
            offset += UInt64(piece.count)
            try inflater.write(piece)
            try sink.check()
        }
        try inflater.finalize()
        try sink.check()
        return sink.written
    }

    static func headerLength(_ start: Data) throws -> Int {
        let length = start.withUnsafeBytes { engf_gzip_header_length($0.baseAddress?.assumingMemoryBound(to: UInt8.self), $0.count) }
        switch length {
        case -1: throw Failure.notGzip
        case ..<0: throw Failure.truncated
        default: return Int(length)
        }
    }

    private final class Sink {
        private let file: FileHandle
        private(set) var written: UInt64 = 0
        private var failure: Error?

        private let limit: UInt64

        init(_ file: FileHandle, limit: UInt64) { (self.file, self.limit) = (file, limit) }

        func take(_ data: Data?) {
            guard let data, failure == nil else { return }
            guard UInt64(data.count) <= limit - written else { failure = Failure.tooLarge; return }
            do {
                try file.write(contentsOf: data)
                written += UInt64(data.count)
            } catch {
                failure = error
            }
        }

        func check() throws { if let failure { throw failure } }
    }
}
