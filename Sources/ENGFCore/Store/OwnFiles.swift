import Foundation
import os

enum OwnFiles {
    static let folder = 0o700, file = 0o600

    static func prepare(database url: URL, isDataFolder: Bool) {
        let files = FileManager.default, parent = url.deletingLastPathComponent()
        if !files.fileExists(atPath: parent.path) {
            try? files.createDirectory(at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: folder])
        } else if isDataFolder {
            close(parent, to: folder)
        }
        if !files.fileExists(atPath: url.path) {
            _ = files.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: file])
        }
        for path in [url.path, url.path + "-wal", url.path + "-shm"] where files.fileExists(atPath: path) { close(URL(fileURLWithPath: path), to: file) }
    }

    static func close(_ url: URL, to mode: Int) {
        let files = FileManager.default
        guard let now = try? files.attributesOfItem(atPath: url.path)[.posixPermissions] as? Int, now != mode else { return }
        do { try files.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path) } catch {
            storeLog.notice("the mode of a file could not be set: \(error.localizedDescription, privacy: .public)")
        }
    }
}
