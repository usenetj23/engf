import Darwin
import Foundation

enum PrivateFile {
    static let smallest = 4 << 20

    static func data(_ url: URL, in folder: URL = FileManager.default.temporaryDirectory) throws -> Data {
        try mappedClone(url, in: folder) ?? Data(contentsOf: url)
    }

    static func mappedClone(_ url: URL, in folder: URL) -> Data? {
        let source = open(url.path, O_RDONLY | O_CLOEXEC)
        guard source >= 0 else { return nil }
        defer { close(source) }
        guard let size = regularSize(source), size >= smallest else { return nil }
        let clone = folder.appendingPathComponent("engf-\(UUID().uuidString).clone").path
        guard fclonefileat(source, AT_FDCWD, clone, UInt32(CLONE_NOFOLLOW | CLONE_NOOWNERCOPY)) == 0 else { return nil }
        let file = open(clone, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
        let isNameless = unlink(clone) == 0 || (chflags(clone, 0) == 0 && unlink(clone) == 0)
        guard file >= 0 else { return nil }
        defer { close(file) }
        guard isNameless, let length = regularSize(file), length == size,
              let bytes = mmap(nil, length, PROT_READ, MAP_PRIVATE, file, 0), bytes != MAP_FAILED else { return nil }
        return Data(bytesNoCopy: bytes, count: length, deallocator: .unmap)
    }

    static func removeLeftovers(in folder: URL = FileManager.default.temporaryDirectory, before date: Date = Date(timeIntervalSinceNow: -3600)) {
        let keys: Set<URLResourceKey> = [.addedToDirectoryDateKey]
        for file in (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: Array(keys))) ?? []
        where file.lastPathComponent.hasPrefix("engf-") && file.pathExtension == "clone" {
            guard let added = try? file.resourceValues(forKeys: keys).addedToDirectoryDate, added < date else { continue }
            if unlink(file.path) != 0, chflags(file.path, 0) == 0 { unlink(file.path) }
        }
    }

    private static func regularSize(_ file: Int32) -> Int? {
        var status = stat()
        guard fstat(file, &status) == 0, status.st_mode & S_IFMT == S_IFREG else { return nil }
        return Int(status.st_size)
    }
}
