import ENGFRust
import Foundation

enum MacPortsRegistry {
    static let prefix = "/opt/local/"
    static let defaultRegistry = "/opt/local/var/macports/registry/registry.db"

    static func package(forPath path: String, registry: String = defaultRegistry) -> PackageOrigin? {
        guard path.hasPrefix(prefix), !path.contains("/../"), FileManager.default.isReadableFile(atPath: registry) else { return nil }
        var (path, registry) = (path, registry)
        var found = WireReader(registry.withUTF8 { registry in path.withUTF8 { path in
            WireReader.filled { engf_macports_port(registry.baseAddress, registry.count, path.baseAddress, path.count, $0, $1) }
        } })
        guard let name = found.text(), let version = found.text(), isPlain(name), isPlain(version), let revision = found.number(Int64.self), let seconds = found.number(Int64.self)
        else { return nil }
        return PackageOrigin(manager: .macPorts, name: name, version: "\(version)_\(revision)",
                             installedAt: seconds > 0 ? Date(timeIntervalSince1970: TimeInterval(seconds)) : nil)
    }

    private static func isPlain(_ text: String) -> Bool {
        text.unicodeScalars.allSatisfy { $0.properties.generalCategory != .control && $0.properties.generalCategory != .format }
    }
}
