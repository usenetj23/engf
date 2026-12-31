import CryptoKit
import ENGFRust
import Foundation

public struct ManagedRefusal: LocalizedError, Sendable, Hashable {
    public var reason: String

    public var errorDescription: String? { shown(reason) }

    public init(reason: String) { self.reason = reason }
}

public struct ManagedSettings: Sendable, Hashable, Codable {
    public struct ManagedRule: Sendable, Hashable, Codable {
        public var action: RuleAction
        public var app: String?
        public var team: String?
        public var server: ServerMatcher
        public var port: PortMatcher
        public var transport: TransportMatcher
        public var direction: DirectionMatcher
        public var name: String?

        public init(action: RuleAction, app: String? = nil, team: String? = nil, server: ServerMatcher = .any, port: PortMatcher = .any,
                    transport: TransportMatcher = .any, direction: DirectionMatcher = .outgoing, name: String? = nil) {
            (self.action, self.app, self.team, self.server, self.port) = (action, app, team, server, port)
            (self.transport, self.direction, self.name) = (transport, direction, name)
        }
    }

    public var mode: OperatingMode?
    public var locksSettings = false
    public var disablesUninstall = false
    public var rules: [ManagedRule] = []

    public init(mode: OperatingMode? = nil, locksSettings: Bool = false, disablesUninstall: Bool = false, rules: [ManagedRule] = []) {
        (self.mode, self.locksSettings, self.disablesUninstall, self.rules) = (mode, locksSettings, disablesUninstall, rules)
    }

    public static let groupID = UUID(uuid: (0x6D, 0x61, 0x6E, 0x61, 0x67, 0x65, 0x64, 0x2D, 0x72, 0x75, 0x6C, 0x65, 0x73, 0x00, 0x00, 0x01))
    static let createdAt = Date(timeIntervalSinceReferenceDate: 0)

    public var enforces: Bool { mode != nil || !rules.isEmpty }


    static let unusableValue = stored("the managed settings hold a value that is not text, a number, true or false, a list or a dictionary")
    static let unusableSize = stored("the managed settings file cannot be read or is larger than 1 MB")
    static let maximumDepth = 8
    static let maximumValues = 20_000

    public static func check(_ preferences: [String: Any]) -> Result<ManagedSettings, ManagedRefusal> {
        payload(preferences).flatMap(check(json:))
    }

    public static func payload(_ preferences: [String: Any]) -> Result<Data, ManagedRefusal> {
        let bounds = PropertyListBounds(values: maximumValues, bytes: ManagedPreferences.maximumBytes, depth: maximumDepth)
        guard bounds.after(preferences) != nil else { return .failure(ManagedRefusal(reason: unusableSize)) }
        guard JSONSerialization.isValidJSONObject(preferences), let json = try? JSONSerialization.data(withJSONObject: preferences, options: [.sortedKeys]) else {
            return .failure(ManagedRefusal(reason: unusableValue))
        }
        return .success(json)
    }

    public static func check(json: Data) -> Result<ManagedSettings, ManagedRefusal> {
        var reader = WireReader(Array(json).withUnsafeBufferPointer { bytes in
            WireReader.filled { engf_managed_read(bytes.baseAddress, bytes.count, $0, $1) }
        })
        guard let status = reader.number(UInt8.self) else { return .failure(ManagedRefusal(reason: stored("the managed settings could not be checked"))) }
        guard status == 0 else { return .failure(ManagedRefusal(reason: reader.text() ?? stored("the managed settings could not be checked"))) }
        guard let settings = settings(&reader) else { return .failure(ManagedRefusal(reason: stored("the managed settings could not be checked"))) }
        return .success(settings)
    }

    private static func settings(_ reader: inout WireReader) -> ManagedSettings? {
        guard let mode = OperatingMode.managed(&reader), let locks = reader.flag(), let uninstall = reader.flag(),
              let rules = reader.list({ Self.rule(&$0) }), reader.isAtEnd else { return nil }
        return ManagedSettings(mode: mode, locksSettings: locks, disablesUninstall: uninstall, rules: rules)
    }

    public static func carried(by rules: [Rule]) -> (rules: [ManagedRule], leftOut: Int) {
        guard let json = try? JSONEncoder().encode(rules) else { return ([], rules.count) }
        var reader = WireReader(Array(json).withUnsafeBufferPointer { bytes in
            WireReader.filled { engf_managed_carried(bytes.baseAddress, bytes.count, $0, $1) }
        })
        guard let leftOut = reader.number(UInt32.self), reader.number(UInt8.self) == 0, let settings = settings(&reader) else { return ([], rules.count) }
        return (settings.rules, Int(leftOut))
    }

    private static func rule(_ reader: inout WireReader) -> ManagedRule? {
        guard let denies = reader.flag(), let app = reader.optionalText(), let team = reader.optionalText(), let kind = reader.number(UInt8.self) else { return nil }
        let server: ServerMatcher
        switch kind {
        case 0: server = .any
        case 1: guard let name = reader.text() else { return nil }; server = .host(name)
        case 2: guard let name = reader.text() else { return nil }; server = .domain(name)
        case 3: guard let range = reader.text().flatMap(CIDR.init) else { return nil }; server = .cidr(range)
        default: return nil
        }
        guard let hasPorts = reader.flag(), let low = reader.number(UInt16.self), let high = reader.number(UInt16.self),
              let transport = reader.number(UInt8.self), let direction = reader.number(UInt8.self),
              let name = reader.optionalText() else { return nil }
        let transports: [TransportMatcher] = [.any, .tcp, .udp, .icmp], directions: [DirectionMatcher] = [.outgoing, .incoming, .both]
        guard Int(transport) < transports.count, Int(direction) < directions.count else { return nil }
        let port: PortMatcher = !hasPorts ? .any : low == high ? .single(low) : .range(low, high)
        return ManagedRule(action: denies ? .deny : .allow, app: app, team: team, server: server, port: port,
                           transport: transports[Int(transport)], direction: directions[Int(direction)], name: name)
    }


    public static var group: RuleGroup { RuleGroup(id: groupID, name: stored("Managed by Your Organization"), color: .gray) }

    public var engineRules: [Rule] {
        rules.enumerated().map { index, managed in
            var rule = Rule(id: Self.id(of: managed, at: index), name: managed.name ?? "", action: managed.action,
                            condition: RuleCondition(app: Self.matcher(for: managed.app, team: managed.team), server: managed.server, port: managed.port,
                                                     transport: managed.transport, direction: managed.direction),
                            createdAt: Self.createdAt, groupID: Self.groupID)
            rule.isManaged = true
            return rule
        }
    }

    private static func matcher(for app: String?, team: String?) -> AppMatcher {
        guard let app else { return .any }
        guard app.hasPrefix("/") else { return .app(AppRef(name: app, bundleID: app, teamID: team)) }
        return .app(AppRef(name: (app as NSString).lastPathComponent, path: app, identifyBy: .path))
    }

    private static func id(of rule: ManagedRule, at index: Int) -> UUID {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        var bytes = Array("managed rule \(index)".utf8)
        bytes += (try? encoder.encode(rule)).map(Array.init) ?? []
        let digest = Array(SHA256.hash(data: bytes))
        return UUID(uuid: (digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6] & 0x0F | 0x50, digest[7],
                           digest[8] & 0x3F | 0x80, digest[9], digest[10], digest[11], digest[12], digest[13], digest[14], digest[15]))
    }

    public static func applying(_ managed: ManagedSettings?, to configuration: FilterConfiguration) -> FilterConfiguration {
        var changed = configuration
        let managedIDs = Set(managed?.engineRules.map(\.id) ?? [])
        changed.rules = configuration.rules.filter { $0.groupID != groupID && !managedIDs.contains($0.id) }.map { rule in
            var rule = rule
            rule.isManaged = false
            return rule
        }
        changed.groups.removeAll { $0.id == groupID }
        guard let managed else { return changed }
        changed.groups.append(group)
        changed.rules += managed.engineRules
        if let mode = managed.mode { changed.mode = mode }
        if managed.enforces {
            changed.filterEnabled = true
            changed.pause = nil
            changed.monitorOnly = false
        }
        return changed
    }
}

extension OperatingMode {
    static func managed(_ reader: inout WireReader) -> OperatingMode?? {
        switch reader.number(UInt8.self) {
        case 0: .some(nil)
        case 1: .alert
        case 2: .silentAllow
        case 3: .silentDeny
        default: nil
        }
    }
}
