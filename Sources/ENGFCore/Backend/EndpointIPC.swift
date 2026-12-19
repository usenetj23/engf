import Foundation

public enum EndpointIPC {
    public static var extensionBundleID: String { FilterIPC.appBundleID + ".endpoint" }
    public static var extensionFileName: String { extensionBundleID + ".systemextension" }
    public static let maximumMessageSize = 1_000_000
    public static let maximumPathLength = CaptureProcess.maximumReportedLength
    public static let maximumIdentifierLength = CaptureProcess.maximumReportedLength
    public static var weakenRight: String { extensionBundleID + ".weaken-policy" }
    public static var weakenRightRule: [String: Any] {
        ["class": "user", "group": "admin", "authenticate-user": true, "allow-root": false, "session-owner": false,
         "shared": false, "timeout": 0, "version": 1]
    }
    public static let authorizationFormLength = 32

    public static func machServiceName(extensionInfo info: [String: Any]?) -> String? {
        (info?["NSEndpointSecurityMachServiceName"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    }

    public static func isEmbedded(in appURL: URL) -> Bool {
        let url = appURL.appendingPathComponent("Contents/Library/SystemExtensions/" + extensionFileName, isDirectory: true)
        return isEnabled(extensionInfo: Bundle(url: url)?.infoDictionary)
    }

    public static func isEnabled(extensionInfo info: [String: Any]?) -> Bool {
        (info?["ENGFEndpointEnabled"] as? String)?.uppercased() == "YES"
    }

    public static func peerRequirement(identifier: String, teamID: String) -> String {
        #if DEBUG
        let developerID = ""
        #else
        let developerID = " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        #endif
        return "anchor apple generic\(developerID) and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(teamID)\""
    }

    public static func encode<T: Encodable>(_ value: T) -> Data? { FilterIPC.encode(value) }
    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) -> T? {
        guard data.count <= maximumMessageSize else { return nil }
        return FilterIPC.decode(type, from: data)
    }

    public static func decodeEvents(_ data: Data) -> [CaptureAccessEvent]? {
        guard let events = decode([CaptureAccessEvent].self, from: data), events.count <= CaptureAccessEngine.queueCapacity,
              events.allSatisfy(isPlausible) else { return nil }
        return events
    }

    public static func decodeStatus(_ data: Data) -> EndpointStatus? { decode(EndpointStatus.self, from: data) }

    public static func decodeApplyAnswer(_ data: Data) -> EndpointApplyAnswer? { decode(EndpointApplyAnswer.self, from: data) }

    public static func batches(_ events: [CaptureAccessEvent], limit: Int = maximumMessageSize) -> [Data] {
        guard !events.isEmpty, let data = encode(events) else { return [] }
        if data.count <= limit { return [data] }
        guard events.count > 1 else { return [] }
        let half = events.count / 2
        return batches(Array(events[..<half]), limit: limit) + batches(Array(events[half...]), limit: limit)
    }

    static func isPlausible(_ event: CaptureAccessEvent) -> Bool {
        let p = event.process
        guard isPlausible(path: p.path, signingID: p.signingID, teamID: p.teamID), (p.pid ?? 0) >= 0 else { return false }
        if case .other(let r) = p.responsibility { return isPlausible(path: r.path, signingID: r.signingID, teamID: r.teamID) }
        return true
    }

    private static func isPlausible(path: String, signingID: String?, teamID: String?) -> Bool {
        !path.isEmpty && path.utf8.count <= maximumPathLength
            && (signingID?.utf8.count ?? 0) <= maximumIdentifierLength
            && (teamID?.utf8.count ?? 0) <= maximumIdentifierLength
    }
}

public enum EndpointClientState: String, Sendable, Codable, Hashable {
    case starting
    case running
    case needsFullDiskAccess
    case notEntitled
    case notPrivileged
    case tooManyClients
    case failed

    public init(newClientResult raw: UInt32) {
        switch raw {
        case 0: self = .running
        case 3: self = .notEntitled
        case 4: self = .needsFullDiskAccess
        case 5: self = .notPrivileged
        case 6: self = .tooManyClients
        default: self = .failed
        }
    }

    public var isRetryable: Bool { self == .needsFullDiskAccess || self == .tooManyClients || self == .failed }
}

public struct EndpointStatus: Sendable, Codable, Hashable {
    public var client: EndpointClientState
    public var droppedEvents: Int
    public var policy: CaptureAccessConfig?
    public var connectedElsewhere: Bool

    public init(client: EndpointClientState, droppedEvents: Int = 0, policy: CaptureAccessConfig? = nil,
                connectedElsewhere: Bool = false) {
        self.client = client; self.droppedEvents = droppedEvents; self.policy = policy
        self.connectedElsewhere = connectedElsewhere
    }

    enum CodingKeys: String, CodingKey { case client, droppedEvents, policy, connectedElsewhere }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        client = try c.decode(EndpointClientState.self, forKey: .client)
        droppedEvents = try c.decode(Int.self, forKey: .droppedEvents)
        policy = try c.decodeIfPresent(CaptureAccessConfig.self, forKey: .policy)
        connectedElsewhere = try c.decodeIfPresent(Bool.self, forKey: .connectedElsewhere) ?? false
    }
}

public struct EndpointApplyAnswer: Sendable, Codable, Hashable {
    public var result: EndpointApplyResult
    public var policy: CaptureAccessConfig?

    public init(result: EndpointApplyResult, policy: CaptureAccessConfig?) { self.result = result; self.policy = policy }
}

public enum EndpointApplyResult: String, Sendable, Codable, Hashable {
    case accepted
    case malformed
    case notAuthorized
    case notSaved

    public var reason: String? {
        switch self {
        case .accepted: nil
        case .malformed: "the policy was not valid"
        case .notAuthorized: "the change was not approved by an administrator"
        case .notSaved: "the policy could not be saved"
        }
    }
}

@objc public protocol EndpointProviderXPC {
    func register(reply: @escaping @Sendable (Data) -> Void)
    func apply(policy: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
}

@objc public protocol EndpointAppXPC {
    func deliver(events: Data)
}
