import Foundation
import SystemConfiguration

enum SystemNetwork {
    struct Snapshot: Equatable {
        var gateway: String?
        var resolvers: [String]
    }

    static func current() -> Snapshot {
        func values(_ key: String) -> [String: Any] {
            SCDynamicStoreCopyValue(nil, key as CFString) as? [String: Any] ?? [:]
        }
        return Snapshot(gateway: values("State:/Network/Global/IPv4")["Router"] as? String,
                        resolvers: values("State:/Network/Global/DNS")["ServerAddresses"] as? [String] ?? [])
    }
}

extension AppModel {
    public static let networkToolsWindowID = "network-tools"

    public func showNetworkTools() { openWindow(id: Self.networkToolsWindowID) }
}
