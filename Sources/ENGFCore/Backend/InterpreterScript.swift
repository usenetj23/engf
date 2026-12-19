import CryptoKit
import Darwin
import Foundation

public struct ScriptRef: Sendable, Codable, Hashable {
    public var path: String
    public var sha256: String?
    public var stamp: String?

    public init(path: String, sha256: String?, stamp: String? = nil) {
        self.path = path; self.sha256 = sha256; self.stamp = stamp
    }

    public var canBeAllowed: Bool { sha256 != nil || stamp != nil }

    public func isUnchanged(_ running: ScriptRef) -> Bool {
        if let sha256, let theirs = running.sha256 { return sha256 == theirs }
        return stamp != nil && stamp == running.stamp
    }

    public var name: String { (path as NSString).lastPathComponent }

    public static func file(at path: String) -> ScriptRef? { InterpreterScript.shared.ref(path) }
}

public final class InterpreterScript: @unchecked Sendable {
    public static let shared = InterpreterScript()

    private static let maximumScriptBytes = 16_777_216
    private static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "fish", "osascript", "swift", "java"]
    private static let versioned = ["python", "ruby", "perl", "node", "php", "lua"]

    struct Stamp: Hashable {
        var path: String
        var device: Int32
        var inode: UInt64
        var size: Int64
        var changed: Int
        var changedNanoseconds: Int
    }

    private let lock = NSLock()
    private var hashes: [Stamp: String] = [:]

    public static func isInterpreter(_ executablePath: String) -> Bool {
        let name = (executablePath as NSString).lastPathComponent.lowercased()
        if shells.contains(name) { return true }
        return versioned.contains { name.hasPrefix($0) && name.dropFirst($0.count).allSatisfy { $0.isNumber || $0 == "." } }
    }

    private static let pythonLetters = Set("bBdEIOPqsSuv")
    private static let shellLetters = Set("efux")
    private static let nodeOptions: Set<String> = ["--enable-source-maps", "--no-warnings", "--trace-warnings", "--no-deprecation"]

    private static func isHarmless(_ option: String, for name: String) -> Bool {
        if name.hasPrefix("node") { return nodeOptions.contains(option) }
        let letters = name.hasPrefix("python") ? pythonLetters : ["sh", "bash", "zsh", "dash", "ksh"].contains(name) ? shellLetters : []
        return option.count > 1 && !option.hasPrefix("--") && option.dropFirst().allSatisfy(letters.contains)
    }

    static func argument(_ arguments: [String], executable: String) -> String? {
        let name = (executable as NSString).lastPathComponent.lowercased()
        var index = 1
        if name == "java" {
            guard arguments.count > 2, arguments[1] == "-jar" else { return nil }
            index = 2
        } else {
            while index < arguments.count, arguments[index].hasPrefix("-"), isHarmless(arguments[index], for: name) { index += 1 }
        }
        guard index < arguments.count else { return nil }
        let script = arguments[index]
        return script.isEmpty || script.hasPrefix("-") ? nil : script
    }

    public func script(pid: Int32, executable: String) -> ScriptRef? {
        guard Self.isInterpreter(executable), let arguments = Self.arguments(pid: pid),
              let script = Self.argument(arguments, executable: executable) else { return nil }
        if script.hasPrefix("/") { return ref(script) }
        guard let directory = Self.workingDirectory(pid: pid) else { return nil }
        return ref((directory as NSString).appendingPathComponent(script))
    }

    func ref(_ path: String) -> ScriptRef? {
        guard let resolved = realpath(path, nil) else { return nil }
        defer { free(resolved) }
        let real = String(cString: resolved)
        var info = stat()
        guard stat(real, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return nil }
        let stamp = Stamp(path: real, device: info.st_dev, inode: UInt64(info.st_ino), size: Int64(info.st_size),
                          changed: info.st_ctimespec.tv_sec, changedNanoseconds: info.st_ctimespec.tv_nsec)
        let record = "\(stamp.inode).\(stamp.size).\(stamp.changed).\(stamp.changedNanoseconds)"
        if let known = lock.withLock({ hashes[stamp] }) { return ScriptRef(path: real, sha256: known, stamp: record) }
        guard info.st_size <= Self.maximumScriptBytes else { return ScriptRef(path: real, sha256: nil, stamp: record) }
        let hash: String
        switch Self.digest(of: real, matching: stamp) {
        case .hash(let value): hash = value
        case .unreadable: return ScriptRef(path: real, sha256: nil, stamp: record)
        case .changed: return ScriptRef(path: real, sha256: nil, stamp: nil)
        }
        lock.withLock {
            if hashes.count >= 512 { hashes.removeAll() }
            hashes[stamp] = hash
        }
        return ScriptRef(path: real, sha256: hash, stamp: record)
    }

    static let hashChunkBytes = 64 << 10

    enum Digest: Equatable {
        case hash(String)
        case unreadable
        case changed
    }

    static func digest(of path: String, matching stamp: Stamp) -> Digest {
        let descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard descriptor >= 0 else { return errno == EACCES || errno == EPERM ? .unreadable : .changed }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        func matches() -> Bool {
            var info = stat()
            return fstat(descriptor, &info) == 0 && info.st_mode & S_IFMT == S_IFREG && info.st_dev == stamp.device
                && UInt64(info.st_ino) == stamp.inode && Int64(info.st_size) == stamp.size
                && info.st_ctimespec.tv_sec == stamp.changed && info.st_ctimespec.tv_nsec == stamp.changedNanoseconds
        }
        guard matches() else { return .changed }
        var hasher = SHA256(), total = 0
        while true {
            let read: Data?
            do { read = try handle.read(upToCount: hashChunkBytes) } catch { return .changed }
            guard let chunk = read, !chunk.isEmpty else { break }
            total += chunk.count
            guard total <= maximumScriptBytes else { return .changed }
            hasher.update(data: chunk)
        }
        guard Int64(total) == stamp.size, matches() else { return .changed }
        return .hash(hasher.finalize().map { String(format: "%02x", $0) }.joined())
    }

    static func arguments(pid: Int32, limit: Int = 16) -> [String]? {
        var name: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&name, 3, nil, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&name, 3, &buffer, &size, nil, 0) == 0, size > MemoryLayout<Int32>.size else { return nil }
        let count = buffer.withUnsafeBytes { $0.load(as: Int32.self) }
        var index = MemoryLayout<Int32>.size
        while index < size, buffer[index] != 0 { index += 1 }
        while index < size, buffer[index] == 0 { index += 1 }
        var arguments: [String] = []
        while arguments.count < min(Int(max(count, 0)), limit), index < size {
            let end = buffer[index..<size].firstIndex(of: 0) ?? size
            arguments.append(String(decoding: buffer[index..<end], as: UTF8.self))
            index = end + 1
        }
        return arguments
    }

    private static func workingDirectory(pid: Int32) -> String? {
        var info = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
        return withUnsafeBytes(of: &info.pvi_cdir.vip_path) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }
}
