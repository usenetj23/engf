import Foundation

public enum PackageRegistryDirect {
    static let registries: Set<String> = Set(ProfileTemplate.registryServices.compactMap(AgentServiceCatalog.service).flatMap(\.hosts))

    public static let hoodLinks = ".hood/bin"

    public static func isHoodInstalled(home: String = FileManager.default.homeDirectoryForCurrentUser.path) -> Bool {
        var isFolder: ObjCBool = false
        return FileManager.default.fileExists(atPath: "\(home)/\(hoodLinks)", isDirectory: &isFolder) && isFolder.boolValue
    }
}

enum HoodName {
    static func matches(_ path: String?) -> Bool { path.map { ($0 as NSString).lastPathComponent == "hood" } ?? false }
}
