import ENGFRust
import Foundation

public enum ManagedPreferences {
    public static let folder = URL(fileURLWithPath: "/Library/Managed Preferences", isDirectory: true)
    public static let maximumBytes = 1_048_576

    public static var unlockRight: String { FilterIPC.extensionBundleID + ".unlock-managed" }
    public static var unlockRightRule: [String: Any] {
        ["class": "user", "group": "admin", "authenticate-user": true, "allow-root": false, "session-owner": false,
         "shared": false, "timeout": 0, "version": 1]
    }

    public enum Reading: Sendable, Equatable {
        case absent
        case valid(ManagedSettings, payload: Data)
        case refused(String)
    }

    public struct Stamp: Sendable, Equatable {
        var device: UInt64, inode: UInt64, size: Int64, modified: Int64, modifiedNanoseconds: Int64
    }

    public static func url(domain: String, in folder: URL = folder) -> URL {
        folder.appendingPathComponent(domain + ".plist", isDirectory: false)
    }

    public static func stamp(domain: String, in folder: URL = folder) -> Stamp? {
        var info = stat()
        guard lstat(url(domain: domain, in: folder).path, &info) == 0 else { return nil }
        return Stamp(device: UInt64(info.st_dev), inode: UInt64(info.st_ino), size: Int64(info.st_size),
                     modified: Int64(info.st_mtimespec.tv_sec), modifiedNanoseconds: Int64(info.st_mtimespec.tv_nsec))
    }

    public static func read(domain: String, in folder: URL = folder, owner: uid_t = 0) -> Reading {
        let descriptor = open(url(domain: domain, in: folder).path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return errno == ENOENT ? .absent : .refused(stored("the managed settings file cannot be read")) }
        defer { close(descriptor) }
        var folderInfo = stat(), info = stat()
        guard lstat(folder.path, &folderInfo) == 0, isGuarded(folderInfo, owner: owner, type: S_IFDIR),
              fstat(descriptor, &info) == 0, isGuarded(info, owner: owner, type: S_IFREG) else {
            return .refused(stored("the managed settings file is not one only the system can write"))
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: false)
        guard info.st_size <= maximumBytes, let data = try? handle.read(upToCount: maximumBytes + 1), data.count <= maximumBytes else {
            return .refused(ManagedSettings.unusableSize)
        }
        guard let preferences = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return .refused(stored("the managed settings file is not a property list dictionary"))
        }
        do throws(ManagedRefusal) {
            let payload = try ManagedSettings.payload(preferences).get()
            return .valid(try ManagedSettings.check(json: payload).get(), payload: payload)
        } catch {
            return .refused(error.reason)
        }
    }

    private static func isGuarded(_ info: stat, owner: uid_t, type: mode_t) -> Bool {
        info.st_uid == owner && info.st_mode & (S_IWGRP | S_IWOTH) == 0 && (info.st_mode & S_IFMT) == type
    }

    public static func isSound(unlockRight definition: [String: Any]) -> Bool {
        var wire = RuleWire()
        wire.list(definition) { wire, item in
            wire.raw(item.key.utf8)
            switch item.value {
            case let text as String: wire.byte(1); wire.raw(text.utf8)
            case let number as NSNumber: wire.byte(2); wire.number(number.doubleValue.bitPattern)
            default: wire.byte(0)
            }
        }
        return engf_managed_right_is_sound(wire.bytes, wire.bytes.count)
    }
}

public struct ManagedState: Sendable, Equatable {
    public static let releaseDelay: TimeInterval = engf_managed_release_seconds()

    public private(set) var inForce: ManagedSettings?
    public private(set) var payload: Data?
    public private(set) var refusal: String?
    private var missingSince: TimeInterval?
    private var refusedAt: TimeInterval?

    public init() {}

    public init(payload: Data?) {
        guard let payload, case .success(let settings) = ManagedSettings.check(json: payload) else { return }
        (inForce, self.payload) = (settings, payload)
    }

    public var awaitsRelease: Bool { missingSince != nil }

    public func isRetried(at now: Date) -> Bool { refusedAt.map { engf_managed_is_retried($0, now.timeIntervalSinceReferenceDate) } ?? false }

    public mutating func adopt(held payload: Data) -> Bool {
        guard inForce == nil, refusal != nil, let held = ManagedState(payload: payload).inForce else { return false }
        (inForce, self.payload) = (held, payload)
        return true
    }

    @discardableResult
    public mutating func take(_ reading: ManagedPreferences.Reading, at now: Date) -> Bool {
        let before = inForce
        let found: UInt8 = switch reading { case .absent: 0; case .valid: 1; case .refused: 2 }
        var missing = missingSince ?? .nan
        let next = engf_managed_next(inForce != nil || refusal != nil, found, now.timeIntervalSinceReferenceDate, &missing)
        missingSince = missing.isNaN ? nil : missing
        if case .refused(let reason) = reading { refusal = reason } else if missingSince == nil { refusal = nil }
        if refusal == nil { refusedAt = nil } else if case .refused = reading { refusedAt = now.timeIntervalSinceReferenceDate }
        if next == 2 { (inForce, payload) = (nil, nil) }
        if next == 3, case .valid(let settings, let payload) = reading { (inForce, self.payload) = (settings, payload) }
        return inForce != before
    }
}
