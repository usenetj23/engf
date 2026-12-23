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
        guard descriptor >= 0 else { return errno == ENOENT ? .absent : .refused("the managed settings file cannot be read") }
        defer { close(descriptor) }
        var folderInfo = stat(), info = stat()
        guard lstat(folder.path, &folderInfo) == 0, isGuarded(folderInfo, owner: owner, type: S_IFDIR),
              fstat(descriptor, &info) == 0, isGuarded(info, owner: owner, type: S_IFREG) else {
            return .refused("the managed settings file is not one only the system can write")
        }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: false)
        guard info.st_size <= maximumBytes, let data = try? handle.read(upToCount: maximumBytes + 1), data.count <= maximumBytes else {
            return .refused("the managed settings file cannot be read or is larger than 1 MB")
        }
        guard let preferences = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
            return .refused("the managed settings file is not a property list dictionary")
        }
        guard let payload = ManagedSettings.payload(preferences) else { return .refused(ManagedSettings.unusableValue) }
        switch ManagedSettings.check(json: payload) {
        case .success(let settings): return .valid(settings, payload: payload)
        case .failure(let refusal): return .refused(refusal.reason)
        }
    }

    private static func isGuarded(_ info: stat, owner: uid_t, type: mode_t) -> Bool {
        info.st_uid == owner && info.st_mode & (S_IWGRP | S_IWOTH) == 0 && (info.st_mode & S_IFMT) == type
    }

    static let bookkeepingKeys: Set<String> = ["created", "modified", "identifier", "requirement", "default-prompt", "tries", "version"]

    public static func isSound(unlockRight definition: [String: Any]) -> Bool {
        let allowed = bookkeepingKeys.union(unlockRightRule.keys)
        guard definition.keys.allSatisfy(allowed.contains) else { return false }
        return definition["class"] as? String == "user" && definition["group"] as? String == "admin"
            && definition["authenticate-user"] as? Bool == true && definition["shared"] as? Bool != true
            && definition["allow-root"] as? Bool != true && definition["session-owner"] as? Bool != true
            && (definition["timeout"] as? Int) == 0
    }
}

public struct ManagedState: Sendable, Equatable {
    public static let releaseDelay: TimeInterval = 15

    public private(set) var inForce: ManagedSettings?
    public private(set) var payload: Data?
    public private(set) var refusal: String?
    private var absentSince: Date?

    public init() {}

    public init(payload: Data?) {
        guard let payload, case .success(let settings) = ManagedSettings.check(json: payload) else { return }
        (inForce, self.payload) = (settings, payload)
    }

    public var awaitsRelease: Bool { absentSince != nil }

    @discardableResult
    public mutating func take(_ reading: ManagedPreferences.Reading, at now: Date) -> Bool {
        let before = inForce
        switch reading {
        case .absent:
            refusal = nil
            guard inForce != nil else { absentSince = nil; break }
            let since = absentSince ?? now
            if now.timeIntervalSince(since) >= Self.releaseDelay {
                (inForce, payload, absentSince) = (nil, nil, nil)
            } else {
                absentSince = since
            }
        case .valid(let settings, let payload): (inForce, self.payload, refusal, absentSince) = (settings, payload, nil, nil)
        case .refused(let reason): (refusal, absentSince) = (reason, nil)
        }
        return inForce != before
    }
}
