import Darwin
import ENGFRust
import Foundation

struct EnvHome: Sendable, Hashable {
    var path: String
    var device: UInt64 = 0
    var owner: UInt64 = 0
}

enum EnvFileDisk {
    typealias Volume = (path: String, isLocal: Bool)

    enum Look {
        case gone
        case unreadable
        case named(String)
        case read(stat, kinds: UInt32)
    }

    static func withoutFetching<R>(_ body: () -> R) -> R? {
        let kind = IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES
        let before = getiopolicy_np(kind, IOPOL_SCOPE_THREAD)
        guard setiopolicy_np(kind, IOPOL_SCOPE_THREAD, IOPOL_MATERIALIZE_DATALESS_FILES_OFF) == 0 else { return nil }
        defer { setiopolicy_np(kind, IOPOL_SCOPE_THREAD, before >= 0 ? before : IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT) }
        return body()
    }

    static func volumes() -> [Volume] {
        let count = getfsstat(nil, 0, MNT_NOWAIT)
        guard count > 0 else { return [] }
        var list = Array(repeating: statfs(), count: Int(count) + 8)
        let filled = getfsstat(&list, Int32(list.count * MemoryLayout<statfs>.stride), MNT_NOWAIT)
        return list.prefix(max(0, Int(filled))).map { volume in
            var volume = volume
            let path = withUnsafeBytes(of: &volume.f_mntonname) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
            return (path, volume.f_flags & UInt32(MNT_LOCAL) != 0)
        }
    }

    static func local(_ homes: [String], volumes: [Volume]) -> [EnvHome] {
        homes.compactMap { home in
            let volume = volumes.filter { home == $0.path || $0.path == "/" || home.hasPrefix($0.path + "/") }.max { $0.path.utf8.count < $1.path.utf8.count }
            guard volume?.isLocal == true, let info = home.withCString({ withFolder($0) { $1 } }) else { return nil }
            return EnvHome(path: home, device: UInt64(bitPattern: Int64(info.st_dev)), owner: UInt64(info.st_uid))
        }
    }

    private static func withFolder<R>(_ path: UnsafePointer<CChar>, _ body: (Int32, stat) -> R?) -> R? {
        let descriptor = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        var info = stat()
        return fstat(descriptor, &info) == 0 ? body(descriptor, info) : nil
    }

    static func list(_ folder: UnsafePointer<CChar>, on devices: Set<UInt64>, _ body: (UnsafePointer<UInt8>, Int, Bool) -> Void) {
        withFolder(folder) { descriptor, info -> Void? in
            guard devices.contains(UInt64(bitPattern: Int64(info.st_dev))), case let copy = fcntl(descriptor, F_DUPFD_CLOEXEC, 0), copy >= 0 else { return nil }
            guard let directory = fdopendir(copy) else { close(copy); return nil }
            defer { closedir(directory) }
            while let entry = readdir(directory) {
                let kind = Int32(entry.pointee.d_type), length = Int(entry.pointee.d_namlen)
                guard kind == DT_DIR || kind == DT_REG, let offset = MemoryLayout<dirent>.offset(of: \.d_name) else { continue }
                body((UnsafeRawPointer(entry) + offset).assumingMemoryBound(to: UInt8.self), length, kind == DT_DIR)
            }
            return ()
        }
    }

    static func holdsRepository(_ folder: String) -> Bool {
        folder.withCString { withFolder($0) { descriptor, _ in
            var info = stat()
            return fstatat(descriptor, ".git", &info, AT_SYMLINK_NOFOLLOW) == 0 && [S_IFDIR, S_IFREG].contains(info.st_mode & S_IFMT)
        } } ?? false
    }

    static func look(at path: String) -> Look {
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
        guard descriptor >= 0 else { return [ENOENT, ENOTDIR, ELOOP].contains(errno) ? .gone : .unreadable }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0 else { return .unreadable }
        guard info.st_mode & S_IFMT == S_IFREG else { return .gone }
        guard info.st_flags & UInt32(SF_DATALESS) == 0 else { return .unreadable }
        if let name = name(of: descriptor), !name.utf8.elementsEqual(path.utf8), name.compare(path, options: .caseInsensitive) == .orderedSame { return .named(name) }
        let kinds = withUnsafeTemporaryAllocation(of: UInt8.self, capacity: Int(ENGF_KEY_SAMPLE)) { buffer -> UInt32? in
            defer { _ = memset_s(buffer.baseAddress, buffer.count, 0, buffer.count) }
            let count = pread(descriptor, buffer.baseAddress, buffer.count, 0)
            return count >= 0 ? engf_key_kinds(buffer.baseAddress, count) : nil
        }
        return kinds.map { .read(info, kinds: $0) } ?? .unreadable
    }

    private static func name(of descriptor: Int32) -> String? {
        withUnsafeTemporaryAllocation(of: CChar.self, capacity: Int(MAXPATHLEN) + 1) { room in
            room.initialize(repeating: 0)
            return fcntl(descriptor, F_GETPATH, room.baseAddress!) == 0 ? String(validatingCString: room.baseAddress!) : nil
        }
    }
}
