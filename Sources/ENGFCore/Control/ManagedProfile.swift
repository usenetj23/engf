import Foundation

extension ManagedSettings {
    public var preferences: [String: Any] {
        var keys: [String: Any] = [:]
        if let mode { keys["Mode"] = mode.rawValue }
        if locksSettings { keys["LockSettings"] = true }
        if disablesUninstall { keys["DisableUninstall"] = true }
        if !rules.isEmpty { keys["Rules"] = rules.map(\.preferences) }
        return keys
    }

    public func profile(domain: String) throws -> Data {
        guard case .success(let read) = Self.check(preferences), read == self else {
            throw ManagedRefusal(reason: stored("these settings would not read back the same from a profile"))
        }
        let payload: [String: Any] = [
            "PayloadType": "com.apple.ManagedClient.preferences", "PayloadVersion": 1,
            "PayloadIdentifier": domain + ".managed.settings", "PayloadUUID": UUID().uuidString, "PayloadDisplayName": "eNGF",
            "PayloadContent": [domain: ["Forced": [["mcx_preference_settings": preferences]]]],
        ]
        let root: [String: Any] = [
            "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": domain + ".managed",
            "PayloadUUID": UUID().uuidString, "PayloadDisplayName": "eNGF managed settings", "PayloadScope": "System",
            "PayloadContent": [payload],
        ]
        return try PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)
    }
}

extension ManagedSettings.ManagedRule {
    var preferences: [String: Any] {
        var keys: [String: Any] = ["action": action.rawValue]
        if let app { keys["app"] = app }
        if let team { keys["team"] = team }
        switch server {
        case .host(let name): keys["host"] = name
        case .domain(let name): keys["domain"] = name
        case .cidr(let range): keys["address"] = "\(range.network)/\(range.prefixLength)"
        default: break
        }
        switch port {
        case .single(let port): keys["port"] = Int(port)
        case .range(let low, let high): keys["port"] = low == high ? "\(low)" : "\(low)-\(high)"
        default: break
        }
        if transport != .any { keys["protocol"] = transport.rawValue }
        if direction != .outgoing { keys["direction"] = direction.rawValue }
        if let name { keys["name"] = name }
        return keys
    }
}
