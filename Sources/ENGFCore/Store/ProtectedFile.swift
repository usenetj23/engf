import Darwin
import Foundation

public enum ProtectedFile {
    public struct WriteError: Error, Sendable, Equatable {
        public let reason: String
    }

    public static func write(_ data: Data, to url: URL) throws(WriteError) {
        let name = url.lastPathComponent
        let temporary = url.deletingLastPathComponent().appendingPathComponent(".\(name).\(UUID().uuidString)")
        let descriptor = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard descriptor >= 0 else { throw WriteError(reason: stored("\(name) could not be created: \(describe(errno))")) }
        let failure = fill(descriptor, with: data) ?? (fsync(descriptor) == 0 ? nil : describe(errno))
        let closed = close(descriptor) == 0 ? nil : describe(errno)
        if let problem = failure ?? closed {
            unlink(temporary.path)
            throw WriteError(reason: stored("\(name) could not be written: \(problem)"))
        }
        guard rename(temporary.path, url.path) == 0 else {
            let problem = describe(errno)
            unlink(temporary.path)
            throw WriteError(reason: stored("\(name) could not be replaced: \(problem)"))
        }
    }

    @discardableResult
    public static func removeLeftovers(in directory: URL) -> Int {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        let leftovers = names.filter(isLeftover)
        for name in leftovers { unlink(directory.appendingPathComponent(name).path) }
        return leftovers.count
    }

    static func isLeftover(_ name: String) -> Bool {
        guard name.hasPrefix("."), let dot = name.lastIndex(of: "."), dot != name.startIndex else { return false }
        return UUID(uuidString: String(name[name.index(after: dot)...])) != nil
    }

    private static func fill(_ descriptor: Int32, with data: Data) -> String? {
        data.withUnsafeBytes { buffer -> String? in
            guard let base = buffer.baseAddress else { return nil }
            var offset = 0
            while offset < buffer.count {
                let written = Darwin.write(descriptor, base.advanced(by: offset), buffer.count - offset)
                if written < 0 {
                    if errno == EINTR { continue }
                    return describe(errno)
                }
                if written == 0 { return stored("nothing was written") }
                offset += written
            }
            return nil
        }
    }

    private static func describe(_ code: Int32) -> String { String(cString: strerror(code)) }
}
