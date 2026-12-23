import Darwin
import Foundation

public enum LaunchItemEnvironment {
    public static let variable = "DYLD_INSERT_LIBRARIES"

    public static func insertedLibraries(inPropertyList data: Data) -> String? {
        insertedLibraries(in: PropertyListFile.dictionary(data))
    }

    public enum Reading: Sendable, Equatable {
        case nothing
        case inserted(String)
        case unreadable
    }

    public static func reading(atPath path: String, owner: uid_t) -> Reading {
        guard let list = PropertyListFile.read(resolvingLinksAt: path, owners: [owner, 0]) else { return .unreadable }
        return insertedLibraries(in: list).map(Reading.inserted) ?? .nothing
    }

    public static func reading(atPath path: String, owner: uid_t, timeout: TimeInterval = 1,
                               completion: @escaping @Sendable (Reading) -> Void) {
        reading(timeout: timeout, read: { reading(atPath: path, owner: owner) }, completion: completion)
    }

    static let maximumPending = 4
    private static let pending = PendingReads(limit: maximumPending)

    static func reading(timeout: TimeInterval, pending: PendingReads = pending, read: @escaping @Sendable () -> Reading,
                        completion: @escaping @Sendable (Reading) -> Void) {
        guard pending.begin() else { return completion(.unreadable) }
        let answer = OnceAnswer(completion)
        DispatchQueue.global(qos: .utility).async {
            let result = read()
            pending.end()
            answer.give(result)
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) { answer.give(.unreadable) }
    }

    private static func insertedLibraries(in list: [String: Any]?) -> String? {
        guard let environment = list?["EnvironmentVariables"] as? [String: Any], let value = environment[variable] as? String else { return nil }
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }
}

final class PendingReads: @unchecked Sendable {
    private let lock = NSLock()
    private let limit: Int
    private var count = 0

    init(limit: Int) { self.limit = limit }

    func begin() -> Bool {
        lock.withLock {
            guard count < limit else { return false }
            count += 1
            return true
        }
    }

    func end() { lock.withLock { count -= 1 } }
}

private final class OnceAnswer: @unchecked Sendable {
    private let lock = NSLock()
    private var completion: (@Sendable (LaunchItemEnvironment.Reading) -> Void)?

    init(_ completion: @escaping @Sendable (LaunchItemEnvironment.Reading) -> Void) { self.completion = completion }

    func give(_ reading: LaunchItemEnvironment.Reading) {
        let taken = lock.withLock { () -> (@Sendable (LaunchItemEnvironment.Reading) -> Void)? in
            defer { completion = nil }
            return completion
        }
        taken?(reading)
    }
}

public enum PropertyListFile {
    static let maximumSize = 1_000_000

    static func dictionary(_ data: Data) -> [String: Any]? {
        try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any]
    }

    public static func read(atPath path: String) -> [String: Any]? { read(atPath: path, owners: nil) }

    static func read(atPath path: String, owners: Set<uid_t>?) -> [String: Any]? {
        let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW_ANY | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_size >= 0, info.st_size <= maximumSize,
              owners?.contains(info.st_uid) ?? true else { return nil }
        var bytes = [UInt8](repeating: 0, count: Int(info.st_size))
        var filled = 0
        while filled < bytes.count {
            let count = bytes.withUnsafeMutableBytes { Darwin.read(descriptor, $0.baseAddress?.advanced(by: filled), $0.count - filled) }
            guard count > 0 else { break }
            filled += count
        }
        return dictionary(Data(bytes.prefix(filled)))
    }

    static func read(resolvingLinksAt path: String, owners: Set<uid_t>) -> [String: Any]? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        return read(atPath: String(cString: resolved), owners: owners)
    }
}
