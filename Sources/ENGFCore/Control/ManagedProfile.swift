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
            throw ManagedRefusal(reason: "these settings would not read back the same from a profile")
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
    static let longestName = 200

    public init?(_ rule: Rule) {
        guard rule.action == .allow || rule.action == .deny, rule.lifetime == .forever, rule.scheduleID == nil, rule.scheduledAction == nil,
              rule.coversHelpers != true, rule.extras == nil, rule.exceptionForBlocklistID == nil, rule.vpn == nil, rule.exitCountry == nil, rule.routeVia == nil, rule.serviceClass == nil else { return nil }
        let c = rule.condition
        guard c.interface == .any, c.geo == .any, c.via == nil, c.script == nil, c.owner == nil, c.whileInterface == nil, !c.verifiedOnly
        else { return nil }
        switch c.app {
        case .any: (app, team) = (nil, nil)
        case .app(let ref) where ref.identifyBy == .path && ref.pinnedHash == nil:
            guard let path = ref.path, !VersionedPath.isPattern(path) else { return nil }
            (app, team) = (path, nil)
        case .app(let ref) where ref.identifyBy == .signature:
            guard let bundleID = ref.bundleID, let teamID = ref.teamID, !teamID.isEmpty else { return nil }
            (app, team) = (bundleID, teamID)
        default: return nil
        }
        switch c.server {
        case .any, .cidr: server = c.server
        case .host(let name): server = .host(DomainName.normalize(name))
        case .domain(let name): server = .domain(DomainName.normalize(name))
        default: return nil
        }
        switch c.port {
        case .any, .single: port = c.port
        case .range(let a, let b): port = a == b ? .single(a) : .range(min(a, b), max(a, b))
        default: return nil
        }
        let shown = String(String.UnicodeScalarView(rule.name.unicodeScalars.filter { $0.properties.generalCategory != .control }.prefix(Self.longestName)))
        (action, transport, direction, name) = (rule.action, c.transport, c.direction, shown.isEmpty ? nil : shown)
    }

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
