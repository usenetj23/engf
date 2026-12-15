import Foundation
import Darwin

public enum AppProcesses {
    private static let maximumNames = 64

    public static func of(executablePath: String) -> (names: [String], pids: [Int32]) {
        guard let bundle = bundle(of: executablePath) else {
            return ([(executablePath as NSString).lastPathComponent], running { $0 == executablePath })
        }
        var names = [(executablePath as NSString).lastPathComponent]
        for name in executableNames(inBundle: bundle) where names.count < maximumNames && !names.contains(name) { names.append(name) }
        return (names, running { $0.hasPrefix(bundle + "/") })
    }

    private static let programFolders = ["Contents/MacOS", "Contents/Helpers", "Contents/Library/LoginItems", "Contents/XPCServices",
                                         "Contents/Frameworks"]
    private static let maximumDepth = 8
    private static let skippedFolders: Set<String> = ["Resources", "Headers", "PrivateHeaders", "Modules", "_CodeSignature"]
    private static let genericPrefixes = ["Electron Helper"]

    static func executableNames(inBundle bundle: String) -> [String] {
        var names: [String] = []
        for folder in programFolders {
            walk(bundle + "/" + folder, depthLeft: maximumDepth, topLevel: true, into: &names)
        }
        return names
    }

    private static func walk(_ path: String, depthLeft: Int, topLevel: Bool, into names: inout [String]) {
        let manager = FileManager.default
        guard names.count < maximumNames, let entries = try? manager.contentsOfDirectory(atPath: path) else { return }
        let isMacOS = (path as NSString).lastPathComponent == "MacOS"
        for entry in entries.sorted() where names.count < maximumNames {
            if entry.hasSuffix(".framework") { continue }
            let full = path + "/" + entry
            guard let attributes = try? manager.attributesOfItem(atPath: full), let type = attributes[.type] as? FileAttributeType else { continue }
            switch type {
            case .typeRegular where isMacOS || (topLevel && (path as NSString).lastPathComponent == "Helpers"
                                                && (attributes[.posixPermissions] as? Int ?? 0) & 0o111 != 0):
                if !genericPrefixes.contains(where: entry.hasPrefix) { names.append(entry) }
            case .typeDirectory where depthLeft > 0 && !skippedFolders.contains(entry):
                walk(full, depthLeft: depthLeft - 1, topLevel: false, into: &names)
            default: break
            }
        }
    }

    public static func ofAsync(executablePath: String) async -> (names: [String], pids: [Int32]) {
        await Task.detached(priority: .userInitiated) { of(executablePath: executablePath) }.value
    }

    static func bundle(of path: String) -> String? {
        guard let end = path.range(of: ".app/") else { return nil }
        return String(path[..<end.lowerBound]) + ".app"
    }

    private static func running(_ belongs: (String) -> Bool) -> [Int32] {
        var pids = [Int32](repeating: 0, count: max(Int(proc_listallpids(nil, 0)), 0) + 64)
        let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.stride))
        guard count > 0 else { return [] }
        var buffer = [UInt8](repeating: 0, count: 4 * Int(MAXPATHLEN))
        return pids.prefix(Int(count)).filter { pid in
            let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
            return length > 0 && belongs(String(decoding: buffer.prefix(Int(length)), as: UTF8.self))
        }
    }
}
