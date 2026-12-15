import Foundation
import Darwin

public enum LoadedLibraries {
    public static let maxChecked = 400
    private static let machOLibraryTypes: Set<UInt32> = [6, 8]
    private static let systemFolders = ["/System/", "/usr/lib/", "/usr/libexec/", "/Library/Apple/", "/private/var/db/",
                                        "/private/var/protected/", "/usr/share/"]

    public static func mappedFiles(pid: Int32) -> [String]? {
        var address: UInt64 = 0
        var seen = Set<String>()
        var order: [String] = []
        for _ in 0..<200_000 {
            var info = proc_regionwithpathinfo()
            let size = Int32(MemoryLayout<proc_regionwithpathinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDREGIONPATHINFO, address, &info, size) > 0 else { return order.isEmpty ? nil : order }
            let path = withUnsafePointer(to: &info.prp_vip.vip_path) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) }
            }
            if !path.isEmpty, seen.insert(path).inserted { order.append(path) }
            let next = info.prp_prinfo.pri_address + info.prp_prinfo.pri_size
            guard next > address else { break }
            address = next
        }
        return order
    }

    static func executablePath(pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    static func isLibraryFile(at path: String) -> Bool {
        guard let handle = FileHandle(forReadingAtPath: path) else { return false }
        defer { try? handle.close() }
        guard let head = try? handle.read(upToCount: 32), head.count >= 16 else { return false }
        let bytes = [UInt8](head)
        func word(_ at: Int, bigEndian: Bool) -> UInt32 {
            let b = bytes[at..<at + 4].map(UInt32.init)
            return bigEndian ? b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3] : b[3] << 24 | b[2] << 16 | b[1] << 8 | b[0]
        }
        if word(0, bigEndian: false) == 0xFEED_FACF { return machOLibraryTypes.contains(word(12, bigEndian: false)) }
        guard word(0, bigEndian: true) == 0xCAFE_BABE, bytes.count >= 20, word(4, bigEndian: true) > 0 else { return false }
        let offset = Int(word(16, bigEndian: true))
        guard (try? handle.seek(toOffset: UInt64(offset))) != nil, let arch = try? handle.read(upToCount: 16), arch.count >= 16 else { return false }
        let a = [UInt8](arch)
        let magic = a[0..<4].reversed().reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        let type = a[12..<16].reversed().reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
        return magic == 0xFEED_FACF && machOLibraryTypes.contains(type)
    }

    static func unsignedLibraries(among files: [String], isLibrary: (String) -> Bool = { isLibraryFile(at: $0) },
                                  kind: (String) -> CodeSigning.Kind) -> [String] {
        var checked = 0
        var found: [String] = []
        for path in files where !systemFolders.contains(where: path.hasPrefix) && isLibrary(path) {
            checked += 1
            if checked > maxChecked { break }
            let signing = kind(path)
            if signing == .adHoc || signing == .unsigned { found.append(path) }
        }
        return found
    }

    public static func unsigned(inProcess pid: Int32, running program: AppIdentity) -> [String]? {
        guard program.signing.isVerified, !program.path.isEmpty, executablePath(pid: pid) == program.path,
              let files = mappedFiles(pid: pid) else { return nil }
        return unsignedLibraries(among: files) { path in
            signingCache.kind(of: path) {
                let url = URL(fileURLWithPath: path)
                return AppIdentityResolver.codeSigning(for: url, fallback: url).kind
            }
        }
    }

    static let signingCache = LibrarySigningCache()
}

final class LibrarySigningCache: @unchecked Sendable {
    private struct Key: Hashable {
        let path: String
        let size: UInt64
        let modified: Date
    }

    private let limit: Int
    private let lock = NSLock()
    private var results: [Key: CodeSigning.Kind] = [:]

    init(limit: Int = 4096) { self.limit = limit }

    var count: Int { lock.withLock { results.count } }

    func kind(of path: String, check: () -> CodeSigning.Kind) -> CodeSigning.Kind {
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: path),
              let size = (attributes[.size] as? NSNumber)?.uint64Value, let modified = attributes[.modificationDate] as? Date else {
            return check()
        }
        let key = Key(path: path, size: size, modified: modified)
        if let known = lock.withLock({ results[key] }) { return known }
        let kind = check()
        lock.withLock {
            if results.count >= limit { results.removeAll(keepingCapacity: true) }
            results[key] = kind
        }
        return kind
    }
}
