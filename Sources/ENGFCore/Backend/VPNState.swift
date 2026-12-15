import Foundation
import Network
import SystemConfiguration

public enum VPNState {
    public static func carriesTraffic(_ path: NWPath) -> Bool {
        guard path.status == .satisfied, let first = path.availableInterfaces.first else { return false }
        return isTunnel(name: first.name, type: first.type)
    }

    static func isTunnel(name: String, type: NWInterface.InterfaceType) -> Bool {
        type == .other && ["utun", "ipsec", "ppp", "tun", "tap"].contains { name.hasPrefix($0) }
    }

    public static func isServiceConnected() -> Bool {
        let pattern = "Setup:/Network/Service/[^/]+/Interface" as CFString
        guard let keys = SCDynamicStoreCopyKeyList(nil, pattern) as? [String] else { return false }
        return keys.contains { key in
            let setup = SCDynamicStoreCopyValue(nil, key as CFString) as? [String: Any] ?? [:]
            guard isVPNService(type: setup["Type"] as? String, subType: setup["SubType"] as? String) else { return false }
            let service = key.dropFirst("Setup:/Network/Service/".count).dropLast("/Interface".count)
            return ["IPv4", "IPv6"].contains { family in
                let state = SCDynamicStoreCopyValue(nil, "State:/Network/Service/\(service)/\(family)" as CFString)
                return (state as? [String: Any])?["InterfaceName"] != nil
            }
        }
    }

    static func isVPNService(type: String?, subType: String?) -> Bool {
        switch type {
        case "IPSec", "VPN": true
        case "PPP": subType == "L2TP" || subType == "PPTP"
        default: false
        }
    }
}

public struct VPNTrust: Sendable {
    public static let delay: TimeInterval = 5

    public private(set) var isTrusted = false
    private var upSince: Date?

    public init() {}

    public mutating func observe(_ carries: Bool, at now: Date) -> Bool {
        guard carries else {
            upSince = nil
            defer { isTrusted = false }
            return isTrusted
        }
        if upSince == nil { upSince = now }
        return settle(at: now)
    }

    public mutating func settle(at now: Date) -> Bool {
        guard !isTrusted, let upSince, now.timeIntervalSince(upSince) >= Self.delay else { return false }
        isTrusted = true
        return true
    }
}
