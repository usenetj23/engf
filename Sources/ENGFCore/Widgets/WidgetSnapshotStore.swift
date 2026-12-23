import Foundation

public enum WidgetSnapshotStore {
    public static let fileName = "widget-snapshot.json"
    public static let groupInfoKey = "ENGFAppGroup"
    public static let widgetKind = "io.github.usenetj23.engf.status"

    public static func containerURL(infoDictionary: [String: Any]? = Bundle.main.infoDictionary) -> URL? {
        guard let group = infoDictionary?[groupInfoKey] as? String, isTeamPrefixed(group) else { return nil }
        return FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
    }

    public static func isTeamPrefixed(_ group: String) -> Bool {
        group.wholeMatch(of: /[A-Z0-9]{10}\.[A-Za-z0-9.\-]+/) != nil
    }

    public static func fileURL(in directory: URL) -> URL { directory.appendingPathComponent(fileName, isDirectory: false) }

    public static func write(_ snapshot: WidgetSnapshot, to directory: URL) throws {
        let data = try WidgetSnapshotCodec.encode(snapshot)
        let url = fileURL(in: directory)
        try data.write(to: url, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    @discardableResult
    public static func remove(from directory: URL) -> Bool {
        let url = fileURL(in: directory)
        guard FileManager.default.fileExists(atPath: url.path) else { return true }
        return (try? FileManager.default.removeItem(at: url)) != nil
    }

    public static func read(from directory: URL) -> WidgetSnapshot? {
        let url = fileURL(in: directory)
        guard let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize, size <= WidgetSnapshotCodec.maximumBytes,
              let data = try? Data(contentsOf: url) else { return nil }
        return WidgetSnapshotCodec.decode(data)
    }
}
