
import Foundation
import CryptoKit


public struct TripwireFile: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var path: String
    public var expectedHash: String
    public var createdAt: Date
    public var trippedAt: Date?
    var size: Int64?
    var modifiedAt: Date?

    public init(id: UUID = UUID(), path: String, expectedHash: String, createdAt: Date = Date(), trippedAt: Date? = nil) {
        self.id = id
        self.path = path
        self.expectedHash = expectedHash
        self.createdAt = createdAt
        self.trippedAt = trippedAt
    }

    func isEvictedAsPlaced(_ status: stat) -> Bool {
        guard status.st_flags & UInt32(SF_DATALESS) != 0, let size, let modifiedAt else { return false }
        return status.st_size == size && abs(status.modified.timeIntervalSince(modifiedAt)) < 0.001
    }

    public var directoryPath: String { URL(fileURLWithPath: path).deletingLastPathComponent().standardizedFileURL.path }
}

extension stat {
    init?(ofFile path: String) {
        self.init()
        guard lstat(path, &self) == 0 else { return nil }
    }

    var modified: Date { Date(timeIntervalSince1970: Double(st_mtimespec.tv_sec) + Double(st_mtimespec.tv_nsec) / 1e9) }
}

public struct TripwireFinding: Sendable, Equatable, Identifiable {
    public enum Kind: String, Sendable, Codable {
        case modified
        case deleted
    }

    public var id: String { "\(path):\(kind.rawValue)" }
    public var path: String
    public var kind: Kind
    public var detectedAt: Date

    public init(path: String, kind: Kind, detectedAt: Date) {
        self.path = path
        self.kind = kind
        self.detectedAt = detectedAt
    }
}

public final class TripwireMonitor: @unchecked Sendable {
    public static var defaultDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return base.appendingPathComponent("eNGF/Tripwire", isDirectory: true)
    }

    public static let fileNamePrefix = "eNGF Canary"

    private let directory: URL
    private let lock = NSLock()
    private var files: [TripwireFile] = []

    public init(directory: URL = TripwireMonitor.defaultDirectory) {
        self.directory = directory
    }

    public var managedFiles: [TripwireFile] {
        lock.lock(); defer { lock.unlock() }
        return files
    }

    @discardableResult
    public func ensureCanaries(count: Int = 3, now: Date = Date()) throws -> [TripwireFile] {
        try ensureCanaries(in: directory, count: count, now: now)
    }

    @discardableResult
    public func ensureCanaries(in folder: URL, count: Int, now: Date = Date()) throws -> [TripwireFile] {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let folderPath = folder.standardizedFileURL.path
        lock.lock(); defer { lock.unlock() }
        var created: [TripwireFile] = []
        while files.filter({ $0.trippedAt == nil && $0.directoryPath == folderPath }).count < count {
            let tag = UUID().uuidString.prefix(4).lowercased()
            let url = folder.appendingPathComponent("\(Self.fileNamePrefix) \(tag).txt")
            guard !FileManager.default.fileExists(atPath: url.path) else { continue }
            let content = Self.canaryContent()
            try content.write(to: url, options: .withoutOverwriting)
            var file = TripwireFile(path: url.standardizedFileURL.path, expectedHash: Self.sha256(content), createdAt: now)
            if let status = stat(ofFile: file.path) { (file.size, file.modifiedAt) = (status.st_size, status.modified) }
            files.append(file)
            created.append(file)
        }
        return created
    }

    public func scan(now: Date = Date()) -> [TripwireFinding] {
        lock.lock(); let snapshot = files.filter { $0.trippedAt == nil }; lock.unlock()
        return snapshot.compactMap { file in
            Self.damage(to: file).map { TripwireFinding(path: file.path, kind: $0, detectedAt: now) }
        }
    }

    public func isIntact(path: String) -> Bool {
        managedFiles.first { $0.path == path }.map { Self.damage(to: $0) == nil } ?? false
    }

    private static func damage(to file: TripwireFile) -> TripwireFinding.Kind? {
        if let status = stat(ofFile: file.path), file.isEvictedAsPlaced(status) { return nil }
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: file.path), options: .mappedIfSafe) else { return .deleted }
        return sha256(data) == file.expectedHash ? nil : .modified
    }

    public func markTripped(path: String, at date: Date) {
        lock.lock(); defer { lock.unlock() }
        guard let index = files.firstIndex(where: { $0.path == path }), files[index].trippedAt == nil else { return }
        files[index].trippedAt = date
    }

    public func forget(path: String) {
        lock.lock(); defer { lock.unlock() }
        files.removeAll { $0.path == path }
    }

    public func removeCanaries() {
        lock.lock()
        let tracked = files
        files.removeAll()
        lock.unlock()
        for file in tracked {
            try? FileManager.default.removeItem(atPath: file.path)
        }
    }

    public func reset(count: Int = 3, now: Date = Date()) throws {
        removeCanaries()
        _ = try ensureCanaries(count: count, now: now)
    }


    private struct Stored: Codable {
        var directory: String?
        var files: [TripwireFile]
    }

    public func encodeToJSON() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        return try JSONEncoder().encode(Stored(directory: directory.path, files: files))
    }

    public static func decodeFromJSON(_ data: Data) -> TripwireMonitor {
        let stored = try? JSONDecoder().decode(Stored.self, from: data)
        let monitor = TripwireMonitor(directory: stored?.directory.map { URL(fileURLWithPath: $0, isDirectory: true) }
                                      ?? TripwireMonitor.defaultDirectory)
        if let stored {
            monitor.lock.lock()
            monitor.files = stored.files
            monitor.lock.unlock()
        }
        return monitor
    }

    static func canaryContent() -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for i in bytes.indices { bytes[i] = UInt8.random(in: UInt8.min...UInt8.max) }
        let token = bytes.map { String(format: "%02x", $0) }.joined()
        let text = """
        This file is a ransomware canary placed by eNGF.
        Please leave it unchanged: eNGF raises an alert when it is modified, renamed or deleted.
        To remove it, turn off canary files in eNGF Settings, Protection, Tripwire.

        \(token)

        """
        return Data(text.utf8)
    }

    static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}


public struct HoneyPortHit: Sendable, Equatable, Identifiable {
    public var id: String { "\(port)@\(detectedAt.timeIntervalSince1970)" }
    public var port: UInt16
    public var source: String
    public var detectedAt: Date

    public init(port: UInt16, source: String = "", detectedAt: Date) {
        self.port = port
        self.source = source
        self.detectedAt = detectedAt
    }
}

public final class HoneyPortMonitor: @unchecked Sendable {
    public static let defaultPort: UInt16 = 1434
    public static let hitInterval: TimeInterval = 60

    private var socketFD: Int32 = -1
    private let lock = NSLock()
    private var lastHitPerPort: [UInt16: Date] = [:]

    public init() {}

    deinit {
        if socketFD >= 0 { close(socketFD) }
    }

    public var listeningPort: UInt16? {
        lock.lock(); defer { lock.unlock() }
        return socketFD >= 0 ? assignedPort : nil
    }
    private var assignedPort: UInt16 = 0

    @discardableResult
    public func start(port: UInt16 = 0) throws -> UInt16 {
        lock.lock(); defer { lock.unlock() }
        guard socketFD < 0 else { return assignedPort }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { throw HoneyPortError.socketFailed }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else { let code = errno; close(fd); throw HoneyPortError.bindFailed(code) }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        var bound = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let gotName = withUnsafeMutablePointer(to: &bound) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                getsockname(fd, sockPtr, &len)
            }
        }
        if gotName == 0 {
            assignedPort = UInt16(bigEndian: bound.sin_port)
        } else {
            assignedPort = port
        }
        socketFD = fd
        return assignedPort
    }

    public func poll(now: Date = Date()) -> [HoneyPortHit] {
        lock.lock(); defer { lock.unlock() }
        guard socketFD >= 0 else { return [] }
        let fd = socketFD
        var buffer = [UInt8](repeating: 0, count: 512)
        var fresh: [HoneyPortHit] = []
        while true {
            var from = sockaddr_in()
            var fromLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = buffer.withUnsafeMutableBytes { bytes in
                withUnsafeMutablePointer(to: &from) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                        recvfrom(fd, bytes.baseAddress, bytes.count, 0, sockPtr, &fromLength)
                    }
                }
            }
            if n < 0 { break }
            if let last = lastHitPerPort[assignedPort], now.timeIntervalSince(last) < Self.hitInterval { continue }
            lastHitPerPort[assignedPort] = now
            fresh.append(HoneyPortHit(port: assignedPort, source: Self.text(of: from.sin_addr), detectedAt: now))
        }
        return fresh
    }

    public func stop() {
        lock.lock(); defer { lock.unlock() }
        if socketFD >= 0 { close(socketFD); socketFD = -1 }
        lastHitPerPort = [:]
    }

    private static func text(of address: in_addr) -> String {
        var copy = address
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &copy, &buffer, socklen_t(buffer.count)) != nil else { return "" }
        return String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    public enum HoneyPortError: Error { case socketFailed, bindFailed(Int32) }
}
