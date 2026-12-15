import Foundation
import SystemConfiguration

public enum NetworkFingerprint {
    public static func make(routers: [NetworkSignatures.Router]) -> String {
        Set(routers.filter { !InterfaceResolver.isTunnelOrLoopback($0.interface) }.map { router in
            let mac = router.mac.flatMap(OuiPrefix.canonicalMAC) ?? "?"
            return "\(router.interface) \(router.address) \(mac)"
        })
        .sorted()
        .joined(separator: ",")
    }

    public static func currentRouters() -> [NetworkSignatures.Router] {
        guard let store = SCDynamicStoreCreate(nil, "eNGF" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/IPv4" as CFString) as? [String]
        else { return [] }
        return keys.compactMap { SCDynamicStoreCopyValue(store, $0 as CFString) as? [String: Any] }
            .compactMap(NetworkSignatures.router(fromService:))
    }

    public static func current() -> String { make(routers: currentRouters()) }

    public static func identifies(_ fingerprint: String) -> Bool {
        fingerprint.split(separator: ",").contains { !$0.hasSuffix(" ?") }
    }
}
