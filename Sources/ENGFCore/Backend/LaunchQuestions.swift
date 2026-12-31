import CryptoKit
import Darwin
import Foundation
import os

public struct LaunchAllowance: Sendable, Codable, Hashable, Identifiable {
    public enum Kind: String, Sendable, Codable, Hashable { case program, file, stamp }

    public var id: UUID
    public var kind: Kind
    public var value: String
    public var sha256: String?
    public var stamp: String?
    public var name: String

    public init(id: UUID = UUID(), kind: Kind, value: String, sha256: String? = nil, stamp: String? = nil, name: String) {
        self.id = id; self.kind = kind; self.value = value; self.sha256 = sha256; self.stamp = stamp; self.name = name
    }

    var content: [String?] { [kind.rawValue, value, sha256, stamp] }

    public func hasSameContent(as other: LaunchAllowance) -> Bool { content == other.content }

    var isPlausible: Bool {
        guard !value.isEmpty, value.utf8.count <= EndpointIPC.maximumPathLength, name.utf8.count <= CaptureProcess.maximumReportedLength else { return false }
        switch kind {
        case .program: return value.utf8.count == 40 && sha256 == nil && stamp == nil
        case .file: return value.hasPrefix("/") && sha256?.utf8.count == 64 && stamp == nil
        case .stamp: return value.hasPrefix("/") && sha256 == nil && stamp.map { !$0.isEmpty && $0.utf8.count <= 128 } == true
        }
    }

    public init?(answering question: LaunchQuestion) {
        switch question.kind {
        case .program:
            guard let hash = question.codeHash else { return nil }
            self.init(kind: .program, value: hash, name: question.name)
        case .script:
            if let sha = question.sha256 {
                self.init(kind: .file, value: question.path, sha256: sha, name: question.name)
            } else if let stamp = question.stamp, question.isPathExact, !question.isOnNetworkVolume {
                self.init(kind: .stamp, value: question.path, stamp: stamp, name: question.name)
            } else {
                return nil
            }
        }
    }
}

public enum LaunchAllowRefusal: Error, Sendable, Equatable {
    case nothingToNameItBy
    case changed

    public var message: String {
        switch self {
        case .nothingToNameItBy: tr("eNGF has nothing to know this file by, so it cannot let it open. It is asked about each time it starts.")
        case .changed: tr("The file is no longer the one eNGF stopped: it was changed, replaced or removed since. Nothing was allowed. Start it again to be asked about it as it is now.")
        }
    }
}

public struct LaunchQuestion: Sendable, Codable, Hashable, Identifiable {
    public enum Kind: String, Sendable, Codable, Hashable { case program, script }

    public var id: UUID
    public var kind: Kind
    public var path: String
    public var isPathExact: Bool
    public var interpreter: String?
    public var codeHash: String?
    public var sha256: String?
    public var stamp: String?
    public var signingID: String?
    public var teamID: String?
    public var startedBy: String?
    public var allowedWithoutApp: Bool
    public var isUnread: Bool
    public var isOnNetworkVolume: Bool
    public var at: Date

    public init(id: UUID = UUID(), kind: Kind, path: String, isPathExact: Bool = true, interpreter: String? = nil, codeHash: String? = nil,
                sha256: String? = nil, stamp: String? = nil, signingID: String? = nil, teamID: String? = nil, startedBy: String? = nil,
                allowedWithoutApp: Bool = false, isUnread: Bool = false, isOnNetworkVolume: Bool = false, at: Date) {
        self.id = id; self.kind = kind; self.path = path; self.isPathExact = isPathExact; self.interpreter = interpreter
        self.codeHash = codeHash; self.sha256 = sha256; self.stamp = stamp; self.signingID = signingID; self.teamID = teamID
        self.startedBy = startedBy; self.allowedWithoutApp = allowedWithoutApp; self.isUnread = isUnread; self.at = at
        self.isOnNetworkVolume = isOnNetworkVolume
    }

    public var name: String { (path as NSString).lastPathComponent }

    public var content: String? { codeHash ?? sha256 ?? stamp }

    var isPlausible: Bool {
        let paths = [path, interpreter ?? "", startedBy ?? ""]
        return path.hasPrefix("/") && paths.allSatisfy { $0.utf8.count <= EndpointIPC.maximumPathLength }
            && [signingID ?? "", teamID ?? ""].allSatisfy { $0.utf8.count <= EndpointIPC.maximumIdentifierLength }
            && (codeHash?.utf8.count ?? 40) == 40 && (sha256?.utf8.count ?? 64) == 64 && (stamp?.utf8.count ?? 0) <= 128
    }
}

public enum LaunchCheck: UInt8, Sendable, Hashable {
    case none = 0, program, script
}

public enum LaunchFiles {
    public enum Quarantine: Sendable, Equatable {
        case downloaded
        case notDownloaded
        case unmarkable
        case unknown
    }

    public static func stamp(_ status: stat) -> String {
        "\(status.st_dev):\(status.st_ino):\(status.st_ctimespec.tv_sec).\(status.st_ctimespec.tv_nsec):\(status.st_size)"
    }

    public static func stamp(path: String) -> String? {
        var status = stat()
        return lstat(path, &status) == 0 ? stamp(status) : nil
    }

    public static func quarantine(path: String) -> Quarantine {
        let answers = [path, ProgramOrigin.outermostBundle(of: path)].compactMap(\.self).map { place -> Quarantine in
            if getxattr(place, DownloadOrigin.attribute, nil, 0, 0, XATTR_NOFOLLOW) >= 0 { return .downloaded }
            switch errno {
            case ENOATTR: return .notDownloaded
            case ENOTSUP: return .unmarkable
            default: return .unknown
            }
        }
        if answers.contains(.downloaded) { return .downloaded }
        if answers.contains(.unknown) { return .unknown }
        return answers.allSatisfy { $0 == .notDownloaded } ? .notDownloaded : .unmarkable
    }

    public static func isQuarantined(path: String) -> Bool { quarantine(path: path) == .downloaded }

    public struct Inspection: Sendable, Equatable {
        public var isSameFile: Bool
        public var quarantine: Quarantine
        public var sha256: String?
    }

    public static func inspect(path: String, stamp expected: String?, hashUntil deadline: DispatchTime? = nil) -> Inspection {
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return Inspection(isSameFile: false, quarantine: .unknown) }
        defer { close(descriptor) }
        var status = stat()
        guard fstat(descriptor, &status) == 0, status.st_mode & S_IFMT == S_IFREG, expected.map({ $0 == stamp(status) }) ?? true else {
            return Inspection(isSameFile: false, quarantine: .unknown)
        }
        var inspection = Inspection(isSameFile: true, quarantine: quarantine(descriptor: descriptor, path: path))
        if let deadline, inspection.quarantine == .downloaded || inspection.quarantine == .unknown {
            inspection.sha256 = sha256(descriptor: descriptor, until: deadline)
        }
        return inspection
    }

    static func quarantine(descriptor: Int32, path: String) -> Quarantine {
        var volume = statfs()
        if fstatfs(descriptor, &volume) == 0, volume.f_flags & UInt32(MNT_QUARANTINE) != 0 { return .downloaded }
        var answers = [fgetxattr(descriptor, DownloadOrigin.attribute, nil, 0, 0, 0) >= 0 ? Quarantine.downloaded : quarantine(errno: errno)]
        if let bundle = ProgramOrigin.outermostBundle(of: path) {
            answers.append(getxattr(bundle, DownloadOrigin.attribute, nil, 0, 0, XATTR_NOFOLLOW) >= 0 ? .downloaded : quarantine(errno: errno))
        }
        if answers.contains(.downloaded) { return .downloaded }
        if answers.contains(.unknown) { return .unknown }
        return answers.allSatisfy { $0 == .notDownloaded } ? .notDownloaded : .unmarkable
    }

    private static func quarantine(errno code: Int32) -> Quarantine {
        switch code {
        case ENOATTR: .notDownloaded
        case ENOTSUP: .unmarkable
        default: .unknown
        }
    }

    public static func isScript(path: String) -> Bool {
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }
        var status = stat(), start = [UInt8](repeating: 0, count: 2)
        guard fstat(descriptor, &status) == 0, status.st_mode & S_IFMT == S_IFREG else { return false }
        return read(descriptor, &start, 2) == 2 && start == Array("#!".utf8)
    }

    public static func sha256(path: String, until deadline: DispatchTime = .distantFuture) -> String? {
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        var status = stat()
        guard fstat(descriptor, &status) == 0, status.st_mode & S_IFMT == S_IFREG else { return nil }
        return sha256(descriptor: descriptor, until: deadline)
    }

    static func sha256(descriptor: Int32, until deadline: DispatchTime) -> String? {
        guard lseek(descriptor, 0, SEEK_SET) == 0 else { return nil }
        var hasher = SHA256()
        var buffer = [UInt8](repeating: 0, count: 1 << 16)
        while true {
            if DispatchTime.now() >= deadline { return nil }
            let count = read(descriptor, &buffer, buffer.count)
            if count < 0 { return nil }
            if count == 0 { break }
            hasher.update(data: buffer[..<count])
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    public static func isLocal(device: dev_t) -> Bool {
        let wanted = getfsstat(nil, 0, MNT_NOWAIT)
        guard wanted > 0 else { return false }
        var mounts = Array(repeating: Darwin.statfs(), count: Int(wanted) + 4)
        let count = mounts.withUnsafeMutableBufferPointer { getfsstat($0.baseAddress, Int32(clamping: $0.count * MemoryLayout<statfs>.stride), MNT_NOWAIT) }
        guard count > 0 else { return false }
        return mounts.prefix(Int(count)).contains { $0.f_fsid.val.0 == device && $0.f_flags & UInt32(MNT_LOCAL) != 0 }
    }
}

struct MountedVolume: Hashable {
    var number: UInt64
    var isLocal: Bool

    init?(holding path: String) {
        let wanted = getfsstat(nil, 0, MNT_NOWAIT)
        guard wanted > 0 else { return nil }
        var mounts = Array(repeating: Darwin.statfs(), count: Int(wanted) + 4)
        let count = mounts.withUnsafeMutableBufferPointer { getfsstat($0.baseAddress, Int32(clamping: $0.count * MemoryLayout<statfs>.stride), MNT_NOWAIT) }
        guard count > 0 else { return nil }
        let path = Array(path.utf8)
        var best: (length: Int, volume: statfs)?
        for mount in mounts.prefix(Int(count)) {
            let name = withUnsafeBytes(of: mount.f_mntonname) { Array($0.prefix { $0 != 0 }) }
            let holds = name == [UInt8(ascii: "/")] || (path.starts(with: name) && (path.count == name.count || path[name.count] == UInt8(ascii: "/")))
            if holds, name.count >= best?.length ?? 0 { best = (name.count, mount) }
        }
        guard let best else { return nil }
        number = UInt64(UInt32(bitPattern: best.volume.f_fsid.val.0)) << 32 | UInt64(UInt32(bitPattern: best.volume.f_fsid.val.1))
        isLocal = best.volume.f_flags & UInt32(MNT_LOCAL) != 0
    }
}

public final class LaunchReadGate: @unchecked Sendable {
    public static let width = 4
    public static let pause: TimeInterval = 60

    private let condition = NSCondition()
    private var running = 0
    private var slow: [dev_t: Date] = [:]

    public init() {}

    public func isSlow(device: dev_t, at now: Date = Date()) -> Bool {
        condition.withLock { slow[device].map { $0 > now } ?? false }
    }

    public func acquire(device: dev_t, until deadline: Date) -> Bool {
        condition.withLock {
            while true {
                if let until = slow[device], until > Date() { return false }
                if running < Self.width {
                    running += 1
                    return true
                }
                guard condition.wait(until: deadline) else { return false }
            }
        }
    }

    public func markSlow(device: dev_t, at now: Date = Date()) {
        condition.withLock {
            slow[device] = now.addingTimeInterval(Self.pause)
            condition.broadcast()
        }
    }

    public func release() {
        condition.withLock {
            running = max(0, running - 1)
            condition.signal()
        }
    }
}
